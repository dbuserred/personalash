"""EFS mounts with TLS and IAM (BH3-INFRA-4) and the nodes' metadata service (the IMDS hop limit), in
two phases (deploy/aws/README.md, "EFS and the metadata service"; docs/threat-model.md).

Phase 1, a deploy plus additive Terraform: every EFS volume mounts with `tls` and `iam` (existing
volumes too, and their pods mount again), the EFS CSI driver's role may mount and write, Kyverno
reads ECR with a role of its own, and no pod off the host network needs the metadata service.
Phase 2, Terraform only and after phase 1 is verified: the file system's policy, and hop limit 1.

Offline: deploy.sh, Terraform and manifests are read as text; efs_imds.py and the in-pod probe run
here against stand-ins. Needs only PyYAML (runs with --noconftest).
"""
from __future__ import annotations

import ast
import http.server
import importlib.util
import json
import re
import socket
import subprocess
import threading
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
AWS = ROOT / "deploy/aws"
TF = AWS / "terraform"
DEPLOY = (AWS / "deploy.sh").read_text()
README = (AWS / "README.md").read_text()
THREAT = (ROOT / "docs/threat-model.md").read_text()


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


efs_imds = _load("efs_imds", AWS / "efs_imds.py")
probe = _load("netpol_probe_for_imds", AWS / "k8s/netpol_probe.py")


def _function(name: str) -> str:
    body = DEPLOY[DEPLOY.index(f"\n{name}() {{"):]
    return body[:body.index("\n}\n") + 3]


def _blocks(text: str, kind: str, type_: str) -> dict[str, str]:
    """{name: body} of every `<kind> "<type_>" "<name>" { ... }` (braces matched)."""
    out = {}
    for m in re.finditer(rf'^{kind}\s+"{re.escape(type_)}"\s+"([^"]+)"\s*\{{', text, re.M):
        depth, i = 1, m.end()
        while depth and i < len(text):
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        out[m.group(1)] = text[m.end():i - 1]
    return out


def _region_tf() -> str:
    return "\n".join(p.read_text() for p in sorted((TF / "modules/region").glob("*.tf")))


def _options() -> list[str]:
    m = re.search(r'^EFS_MOUNT_OPTIONS="([^"]*)"$', DEPLOY, re.M)
    assert m, "EFS_MOUNT_OPTIONS in deploy.sh"
    return m.group(1).split(",")


def _storage_classes() -> list[dict]:
    """deploy.sh's StorageClasses, its heredoc filled in as the shell would."""
    body = _function("storage_classes")
    doc = body[body.index("<<EOF\n") + 6:body.index("\nEOF\n")]
    doc = (doc.replace("$EFS_MOUNT_OPTIONS", ",".join(_options()))
              .replace("$kms", "arn:aws:kms:us-east-1:111122223333:key/k").replace("$efs", "fs-0123"))
    return list(yaml.safe_load_all(doc))


# ---- phase 1: every EFS mount with tls and iam ---------------------------------------------------------

def test_phase1_the_efs_storage_class_mounts_with_tls_and_iam():
    assert _options() == ["tls", "iam"]
    efs = [sc for sc in _storage_classes() if sc["provisioner"] == "efs.csi.aws.com"]
    assert len(efs) == 1 and efs[0]["metadata"]["name"] == "cp-efs"
    assert efs[0]["mountOptions"] == ["tls", "iam"]


def test_phase1_the_storage_class_change_is_one_kubernetes_accepts_in_place():
    """A StorageClass's parameters, provisioner, reclaimPolicy and volumeBindingMode can't change
    (the apply would fail and stop the deploy); mountOptions can. The parameters are the ones every
    existing EFS volume was made with, and encryption in transit stays on (the driver's default)."""
    efs = next(sc for sc in _storage_classes() if sc["metadata"]["name"] == "cp-efs")
    assert efs["parameters"] == {"provisioningMode": "efs-ap", "fileSystemId": "fs-0123", "directoryPerms": "700",
                                 "uid": "10001", "gid": "10001"}
    assert set(efs) == {"apiVersion", "kind", "metadata", "provisioner", "parameters", "mountOptions"}
    gp3 = next(sc for sc in _storage_classes() if sc["metadata"]["name"] == "cp-gp3")
    assert "mountOptions" not in gp3


def _yaml_docs():
    for path in sorted(ROOT.joinpath("deploy").rglob("*.yaml")):
        if "templates" in path.parts:
            continue  # the chart's templates aren't YAML until rendered; the chart has no PV or StorageClass
        try:
            docs = list(yaml.safe_load_all(path.read_text().replace("__", "x")))
        except yaml.YAMLError:
            continue
        for d in docs:
            if isinstance(d, dict):
                yield path, d


def test_phase1_every_efs_volume_the_repository_defines_mounts_with_tls_and_iam():
    found = []
    for path, d in _yaml_docs():
        if d.get("kind") == "StorageClass" and d.get("provisioner") == "efs.csi.aws.com":
            found.append((path, d))
        if d.get("kind") == "PersistentVolume" and ((d.get("spec") or {}).get("csi") or {}).get("driver") == "efs.csi.aws.com":
            found.append((path, d))
    for path, d in found:
        opts = d.get("mountOptions") or (d.get("spec") or {}).get("mountOptions") or []
        assert {"tls", "iam"} <= set(opts), (path, d["metadata"]["name"])
    # And the one deploy.sh writes (above); nothing else in deploy.sh names the EFS provisioner.
    assert DEPLOY.count("provisioner: efs.csi.aws.com") == 1
    templates = "\n".join(p.read_text() for p in (ROOT / "deploy/helm/control-plane/templates").glob("*.yaml"))
    assert "efs.csi.aws.com" not in templates and "kind: PersistentVolume\n" not in templates


def _pv(name, driver="efs.csi.aws.com", options=None, stamp=None, claim=("cp", "cp-control-plane-data"),
        created="2026-01-01T00:00:00Z"):
    md = {"name": name, "creationTimestamp": created}
    if stamp is not None:
        md["annotations"] = {efs_imds.STAMP: str(stamp)}
    spec = {"csi": {"driver": driver, "volumeHandle": "fs-0123::fsap-1"} if driver else None,
            "claimRef": {"namespace": claim[0], "name": claim[1]}}
    if driver is None:
        spec = {"hostPath": {"path": "/x"}, "claimRef": spec["claimRef"]}
    if options is not None:
        spec["mountOptions"] = options
    return {"metadata": md, "spec": spec}


def test_phase1_existing_efs_volumes_get_the_options_once_keeping_their_own():
    pvs = {"items": [_pv("pvc-a"), _pv("pvc-b", options=["noresvport"]), _pv("pvc-c", options=["tls", "iam"]),
                     _pv("local", driver=None)]}
    patches = dict(efs_imds.pv_patches(pvs, ["tls", "iam"], 1765000000))
    assert set(patches) == {"pvc-a", "pvc-b"}
    assert patches["pvc-a"] == {"metadata": {"annotations": {efs_imds.STAMP: "1765000000"}},
                                "spec": {"mountOptions": ["tls", "iam"]}}
    assert patches["pvc-b"]["spec"]["mountOptions"] == ["noresvport", "tls", "iam"]
    # Once they have them: no patch, no new stamp, so no new rollout.
    done = {"items": [_pv("pvc-a", options=["tls", "iam"], stamp=1765000000),
                      _pv("pvc-b", options=["noresvport", "tls", "iam"], stamp=1765000000), _pv("pvc-c", options=["tls", "iam"])]}
    assert efs_imds.pv_patches(done, ["tls", "iam"], 1765009999) == []
    assert efs_imds.stamp(done) == "1765000000"
    assert efs_imds.stamp({"items": [_pv("pvc-c", options=["tls", "iam"])]}) == ""


def test_phase1_the_cli_prints_merge_patches_deploy_sh_applies():
    pvs = {"items": [_pv("pvc-a")]}
    out = subprocess.run(["python3", str(AWS / "efs_imds.py"), "pv-patches", "tls,iam", "17"], input=json.dumps(pvs),
                         capture_output=True, text=True, check=True).stdout
    name, patch = out.strip().split(" ", 1)
    assert name == "pvc-a" and json.loads(patch)["spec"]["mountOptions"] == ["tls", "iam"]


def test_phase1_deploy_gives_the_volumes_their_options_before_the_control_plane_rolls():
    deploy = _function("deploy")
    assert deploy.index('storage_classes "$mode"') < deploy.index('control_plane "$mode" "$image"')
    # Staging only: the rehearsal's branch never reaches storage_classes (kind has no EFS).
    rehearsal = deploy[deploy.index('if [ "$mode" = rehearsal ]; then\n    store_standin'):deploy.index('engine "$mode"')]
    assert rehearsal.index("rehearsal_shared_volume") < rehearsal.index("else") < rehearsal.index("storage_classes")
    sc = _function("storage_classes")
    assert "mountOptions: [$EFS_MOUNT_OPTIONS]" in sc and sc.rstrip().endswith("efs_volumes\n}")
    vols = _function("efs_volumes")
    assert 'pv-patches "$EFS_MOUNT_OPTIONS"' in vols and 'kubectl patch pv "$name" --type merge' in vols
    cp = _function("control_plane")
    block = cp[cp.index('if [ "$mode" != rehearsal ]; then\n    # The pods read their secrets'):]
    block = block[:block.index("\n  fi\n")]
    assert 'efs_stamp="$(efs_mounts_stamp)"' in block
    assert '"podAnnotations.efs-mount-options=$efs_stamp"' in block
    assert '[ "$mode" = rehearsal ] || efs_mounts_report' in cp


def test_phase1_the_chart_rolls_every_pod_that_mounts_the_volume_without_a_gap():
    """The stamp is a pod annotation of every Deployment that mounts the data volume (API,
    controller, analytics workers), each rolled with maxUnavailable 0: an old pod stops only after
    its replacement, with the new mount, is ready. A replacement that can't mount leaves the old
    pods serving (and helm --wait fails the deploy)."""
    tpl = ROOT / "deploy/helm/control-plane/templates"
    for f in ("deployment-api.yaml", "deployment-controller.yaml", "sandbox.yaml"):
        text = (tpl / f).read_text()
        assert "Values.podAnnotations" in text and "maxUnavailable: 0" in text, f
    assert "--wait" in _function("control_plane")


def _pod(name, created, claim="cp-control-plane-data", ns="cp", phase="Running", host=False, role="", labels=None):
    env = [{"name": "AWS_ROLE_ARN", "value": role}] if role else []
    return {"metadata": {"name": name, "namespace": ns, "creationTimestamp": created, "labels": labels or {}},
            "spec": {"hostNetwork": host, "containers": [{"name": "c", "env": env}],
                     "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": claim}}] if claim else []},
            "status": {"phase": phase}}


def test_phase1_a_pod_that_mounted_before_its_volume_had_the_options_is_found():
    stamp = 1767225600  # 2026-01-01T00:00:00Z
    pvs = {"items": [_pv("pvc-a", options=["tls", "iam"], stamp=stamp)]}
    pods = {"items": [_pod("api-old", "2025-12-31T23:00:00Z"), _pod("api-new", "2026-01-01T00:05:00Z"),
                      _pod("job-done", "2025-12-01T00:00:00Z", phase="Succeeded"),
                      _pod("other", "2025-12-01T00:00:00Z", claim="something-else")]}
    ok, problems, notes = efs_imds.mounts(pvs, pods, ["tls", "iam"])
    assert not ok and len(problems) == 1 and "cp/api-old" in problems[0]
    ok, problems, _ = efs_imds.mounts(pvs, {"items": pods["items"][1:]}, ["tls", "iam"])
    assert ok and not problems
    # A volume without the options is reported even with no pod on it.
    ok, problems, _ = efs_imds.mounts({"items": [_pv("pvc-z")]}, {"items": []}, ["tls", "iam"])
    assert not ok and "pvc-z" in problems[0]


def test_phase1_the_storage_class_check():
    ok, _ = efs_imds.storageclass({"provisioner": "efs.csi.aws.com", "mountOptions": ["tls", "iam"]}, ["tls", "iam"])
    assert ok
    ok, line = efs_imds.storageclass({"provisioner": "efs.csi.aws.com"}, ["tls", "iam"])
    assert not ok and "tls, iam" in line
    ok, _ = efs_imds.storageclass({"provisioner": "efs.csi.aws.com", "mountOptions": ["tls", "iam"],
                                   "parameters": {"encryptInTransit": "false"}}, ["tls", "iam"])
    assert not ok


# ---- phase 1: Terraform, additive only ------------------------------------------------------------------

def test_phase1_the_efs_csi_role_may_mount_and_write_this_file_system_but_not_as_root():
    tf = _region_tf()
    doc = _blocks(tf, "data", "aws_iam_policy_document")["efs_client"]
    assert re.search(r'actions\s*=\s*\["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"\]', doc)
    assert "resources = [aws_efs_file_system.this.arn]" in doc and '"elasticfilesystem:ClientRootAccess"' not in tf
    pol = _blocks(tf, "resource", "aws_iam_policy")["efs_client"]
    assert "data.aws_iam_policy_document.efs_client.json" in pol
    irsa = re.search(r'module "efs_csi_irsa" \{(.*?)\n\}', tf, re.S).group(1)
    assert "attach_efs_csi_policy = true" in irsa
    assert re.search(r"role_policy_arns\s*=\s*\{\s*efs_client\s*=\s*aws_iam_policy\.efs_client\.arn\s*\}", irsa)
    assert '"kube-system:efs-csi-controller-sa", "kube-system:efs-csi-node-sa"' in irsa


def test_phase1_kyverno_reads_ecr_with_a_role_of_its_own():
    tf = (TF / "modules/region/kyverno.tf").read_text()
    trust = _blocks(tf, "data", "aws_iam_policy_document")["kyverno_trust"]
    assert '"sts:AssumeRoleWithWebIdentity"' in trust and "module.eks.oidc_provider_arn" in trust
    assert '${module.eks.oidc_provider}:aud' in trust and '"sts.amazonaws.com"' in trust
    assert '${module.eks.oidc_provider}:sub' in trust and "local.kyverno_service_accounts" in trust
    sas = re.findall(r'"system:serviceaccount:kyverno:(kyverno-[a-z-]+)"', tf)
    assert sas == ["kyverno-admission-controller", "kyverno-reports-controller", "kyverno-background-controller"]
    ecr = _blocks(tf, "data", "aws_iam_policy_document")["kyverno_ecr"]
    actions = set(re.findall(r'"(ecr:[A-Za-z]+)"', ecr))
    assert actions == {"ecr:GetAuthorizationToken", "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage",
                       "ecr:DescribeImages", "ecr:DescribeRepositories", "ecr:GetDownloadUrlForLayer", "ecr:ListImages"}
    assert not re.search(r'"ecr:(Put|Delete|Upload|Initiate|Complete|Set|Create|Tag)', ecr)
    read = ecr[ecr.index('"ReadOurRepository"'):]
    assert "repository/${var.kyverno_ecr_repository}" in read and 'resources = ["*"]' not in read
    # No module call (a new one would need `terraform init`); the role exists only where configured.
    assert "module " not in re.sub(r"#.*", "", tf)
    for kind in ("aws_iam_role", "aws_iam_policy", "aws_iam_role_policy_attachment"):
        assert "count" in _blocks(tf, "resource", kind)["kyverno" if kind == "aws_iam_role" else "kyverno_ecr"]
    staging = (TF / "staging/main.tf").read_text()
    assert staging.count("kyverno_ecr_repository = aws_ecr_repository.control_plane.name") == 2
    for slot in ("primary", "recovery"):
        assert f"kyverno_role  = module.{slot}.kyverno_role_arn" in staging
        assert f"efs_csi_role  = module.{slot}.efs_csi_role_arn" in staging
    outputs = (TF / "modules/region/outputs.tf").read_text()
    assert 'output "kyverno_role_arn"' in outputs and 'output "efs_csi_role_arn"' in outputs


def test_phase1_deploy_gives_kyvernos_controllers_the_role_outside_the_rehearsal():
    body = _function("policies")
    block = body[body.index("# ---- Kyverno's own AWS identity"):body.index("# ---- end of Kyverno's own AWS identity")]
    assert 'if [ "$slot" != rehearsal ]; then' in block and 'krole="$(kyverno_role "$slot")"' in block
    assert "for c in admissionController reportsController backgroundController; do" in block
    assert '"$c.rbac.serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=$krole"' in block
    # A pod gets a role's credentials only when it starts: the role is a pod annotation too.
    assert '"$c.podAnnotations.cp/aws-role=$krole"' in block
    assert '-f "$HERE/policies/kyverno-values.yaml" "${kyverno_sets[@]}" --wait' in body
    assert "helm upgrade --install kyverno \"$chart\" --namespace kyverno" in body
    assert "kyverno_role() { cfg \"(c['regions']['$1'].get('kyverno_role') or '')\"" in DEPLOY


def test_phase1_the_load_balancer_controller_is_given_its_region_and_vpc():
    body = _function("lb_controller")
    assert '--set-string region="$(region_of "$mode")"' in body
    assert "--set-string vpcId=\"$(cfg \"c['regions']['$mode']['vpc_id']\")\"" in body
    assert "eks\\.amazonaws\\.com/role-arn=$role" in body


def test_the_hardening_moves_no_module_or_provider_version():
    """Neither phase moves a module or provider version (phase 2's file system policy and hop limit
    are tested below)."""
    tf = _region_tf()
    assert re.findall(r'version\s*=\s*"([^"]+)"', tf).count("~> 5.55") >= 5
    assert '"~> 20.37"' in tf and '"~> 5.21"' in tf
    for f in ("modules/region/versions.tf", "staging/versions.tf"):
        assert 'version = "~> 5.95"' in (TF / f).read_text()


def _run_deploy_functions(tmp_path: Path, pvs: dict, script: str) -> tuple[str, str]:
    """deploy.sh's EFS functions, run by bash against a kubectl that serves `pvs` and records what
    it is asked to do."""
    (tmp_path / "pvs.json").write_text(json.dumps(pvs))
    kubectl = tmp_path / "kubectl"
    kubectl.write_text('#!/usr/bin/env bash\necho "$*" >> "$KLOG"\n'
                       'case "$1 $2" in "get pv") cat "$PVS" ;; esac\n')
    kubectl.chmod(0o755)
    funcs = "".join(_function(n) for n in ("efs_volumes", "efs_mounts_stamp"))
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin", "KLOG": str(tmp_path / "kubectl.log"), "PVS": str(tmp_path / "pvs.json")}
    prog = (f'set -euo pipefail\nHERE="{AWS}"\nEFS_MOUNT_OPTIONS="{",".join(_options())}"\n'
            'log() { echo "log: $*"; }\ndie() { echo "die: $*"; exit 1; }\n' + funcs + script)
    out = subprocess.run(["bash", "-c", prog], capture_output=True, text=True, env=env, check=True).stdout
    klog = tmp_path / "kubectl.log"
    return out, klog.read_text() if klog.exists() else ""


def test_phase1_deploy_sh_patches_existing_volumes_and_stamps_them(tmp_path):
    out, log = _run_deploy_functions(tmp_path, {"items": [_pv("pvc-a"), _pv("local", driver=None)]}, "efs_volumes\n")
    patch = [ln for ln in log.splitlines() if ln.startswith("patch ")]
    assert len(patch) == 1 and patch[0].startswith("patch pv pvc-a --type merge -p ")
    body = json.loads(patch[0].split(" -p ", 1)[1])
    assert body["spec"]["mountOptions"] == ["tls", "iam"] and body["metadata"]["annotations"][efs_imds.STAMP].isdigit()
    assert "EFS volume pvc-a: mounts with tls,iam" in out
    # Already done: nothing patched, and the stamp is the one the pods carry.
    (tmp_path / "kubectl.log").unlink()
    out, log = _run_deploy_functions(tmp_path, {"items": [_pv("pvc-a", options=["tls", "iam"], stamp=42)]},
                                     'efs_volumes\necho "stamp=$(efs_mounts_stamp)"\n')
    assert "patch " not in log and "stamp=42" in out


# ---- phase 1: nothing off the host network needs the metadata service --------------------------------------

# Every workload a staging deploy runs, and why it doesn't need the node's metadata service from a
# pod once the hop limit is 1: it makes no AWS call; or it has a role of its own (IRSA) and its
# region (from the pod's environment, EKS's webhook, or its configuration); or it runs on the host
# network (one hop). deploy/aws/README.md, "EFS and the metadata service", has the same table.
OURS = {  # manifests in this repository: kind/name -> how
    "Deployment/cache-proxy": "no AWS", "StatefulSet/strata-cache": "no AWS", "CronJob/canary": "no AWS",
    "Job/__NAME__": "no AWS", "Deployment/cp-cap-api": "no AWS", "Deployment/cp-cap-controller": "no AWS",
    "Job/datasets-build": "IRSA", "Job/datasets-sync": "IRSA", "DaemonSet/cp-gvisor-installer": "no AWS",
    "Pod/cp-gvisor-check": "no AWS", "CronJob/isolation-canary": "no AWS", "CronJob/restore-drill": "no AWS",
    "Deployment/vault": "no AWS", "Job/tour": "no AWS", "Pod/tour-live": "no AWS", "Deployment/valkey": "no AWS",
    "Deployment/prometheus": "no AWS", "Deployment/alertmanager": "no AWS", "Deployment/kube-state-metrics": "no AWS",
}


def _workloads():
    for path in sorted(list((AWS / "k8s").glob("*.yaml")) + list((ROOT / "deploy/monitoring/k8s").glob("*.yaml"))):
        for d in yaml.safe_load_all(path.read_text()):
            if isinstance(d, dict) and d.get("kind") in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"):
                yield path, d


def _pod_spec(d: dict) -> dict:
    spec = d.get("spec") or {}
    if d["kind"] == "Pod":
        return spec
    if d["kind"] == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    return spec["template"]["spec"]


def test_phase1_every_workload_of_ours_is_classified_for_the_metadata_service():
    seen = set()
    for path, d in _workloads():
        key = f"{d['kind']}/{d['metadata']['name']}"
        seen.add(key)
        assert key in OURS, f"{path.name}: {key} is new: classify it here and in the README's table"
        spec = _pod_spec(d)
        assert not spec.get("hostNetwork"), key
        text = json.dumps(d)
        if OURS[key] == "IRSA":
            env = {e["name"]: e.get("value") for c in spec["containers"] for e in c.get("env") or []}
            assert env.get("AWS_REGION"), f"{key}: an AWS caller names its region"
            assert spec.get("serviceAccountName"), key
        else:
            assert "boto3" not in text and "AWS_ROLE_ARN" not in text, key
    assert seen == set(OURS), set(OURS) - seen


def test_phase1_third_party_aws_callers_have_a_role_and_a_region():
    """The components deploy.sh installs that call AWS from a pod: each gets a role (a service account
    annotation) and its region; Terraform makes the roles."""
    tf = _region_tf()
    # The engine (barman to S3): its pods' service account carries the engine's role.
    assert 'eks.amazonaws.com/role-arn: \\"$role_arn\\"' in _function("engine")
    assert '"serviceAccountTemplate"' in (AWS / "k8s/restore_drill.py").read_text()
    # The External Secrets Operator: a role, and the SecretStore names the region.
    assert "eks\\.amazonaws\\.com/role-arn=$role" in _function("external_secrets_operator")
    assert '"region": region' in (AWS / "external_secrets.py").read_text()
    # The CSI drivers' controllers (EKS add-ons): IRSA roles; they read their region from it, or from
    # the Kubernetes API when the metadata service doesn't answer (both drivers do since long before
    # the versions here). Their node pods: the EFS one runs on the host network.
    assert re.search(r"aws-ebs-csi-driver\s*=\s*\{[^}]*service_account_role_arn\s*=\s*module\.ebs_csi_irsa\.iam_role_arn",
                     tf), "the EBS CSI driver add-on uses its own IRSA role"
    assert "service_account_role_arn = module.efs_csi_irsa.iam_role_arn" in tf
    # The load balancer controller and Kyverno: above.


def _boto_calls(path: Path):
    tree = ast.parse(path.read_text())
    imports = any(isinstance(n, (ast.Import, ast.ImportFrom)) and any(a.name.startswith("boto3") for a in n.names)
                  for n in ast.walk(tree))
    if not imports:
        return []
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr in ("client", "resource")]


def test_phase1_every_boto3_client_in_the_control_plane_names_its_region():
    """botocore never asks the metadata service for a region, but an SDK default is no place to
    leave it: every client the API and controller pods make names its region."""
    calls = []
    for path in sorted((ROOT / "control_plane").rglob("*.py")):
        for call in _boto_calls(path):
            calls.append(path)
            assert any(k.arg == "region_name" for k in call.keywords), f"{path}:{call.lineno}"
    assert calls, "the scan sees the clients it guards"


# ---- phase 1: the check between the phases --------------------------------------------------------------

class _TokenHandler(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):  # noqa: N802
        assert self.path == "/latest/api/token" and self.headers["X-aws-ec2-metadata-token-ttl-seconds"]
        body = b"AQAEAsecret-token-never-printed"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_phase1_the_imds_probe_tells_reachable_from_hop_limit_from_blocked(capsys):
    srv = http.server.HTTPServer(("127.0.0.1", 0), _TokenHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        out = probe.imds(f"127.0.0.1:{srv.server_port}", timeout=2)
        assert out["state"] == "reachable" and out["http"] == 200
        assert "secret-token" not in json.dumps(out)
    finally:
        srv.shutdown()
    # Connected, never answered: what a pod sees with the hop limit at 1.
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen(5)
    try:
        out = probe.imds(f"127.0.0.1:{silent.getsockname()[1]}", timeout=0.5)
        assert out["state"] == "no-answer"
    finally:
        silent.close()
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    assert probe.imds(f"127.0.0.1:{port}", timeout=0.5)["state"] == "no-connection"
    # The command line prints one line, which efs_imds.py judges.
    assert probe.main(["imds", f"127.0.0.1:{port}"]) == 0
    line = capsys.readouterr().out
    assert line.startswith("IMDS-PROBE ")
    assert efs_imds.imds(line)[0] == efs_imds.IMDS_UNREACHABLE
    assert efs_imds.imds('IMDS-PROBE {"state": "reachable", "http": 200, "target": "x"}')[0] == efs_imds.IMDS_REACHABLE
    assert efs_imds.imds('IMDS-PROBE {"state": "no-answer", "target": "x"}')[0] == efs_imds.IMDS_UNREACHABLE
    assert efs_imds.imds("Error from server (Forbidden)")[0] == efs_imds.IMDS_ERROR


def test_phase1_the_nodes_metadata_options():
    two = [{"id": f"i-{n}", "hop": 2, "tokens": "required", "endpoint": "enabled"} for n in range(3)]
    one = [dict(i, hop=1) for i in two]
    assert efs_imds.nodes(two)[0] == efs_imds.NODES_HOP2 and "3 node(s): hop limit 2" in efs_imds.nodes(two)[1]
    assert efs_imds.nodes(one)[0] == efs_imds.NODES_HOP1
    assert efs_imds.nodes(one[:1] + two[1:])[0] == efs_imds.NODES_MIXED
    assert efs_imds.nodes([])[0] == efs_imds.NODES_UNKNOWN


def test_phase1_identities_tell_a_role_of_its_own_from_the_nodes():
    role = "arn:aws:iam::111122223333:role/cp-staging-use1-kyverno"
    adm = {"app.kubernetes.io/instance": "kyverno", "app.kubernetes.io/component": "admission-controller"}
    pods = {"items": [_pod("k1", "2026-01-01T00:00:00Z", claim=None, ns="kyverno", role=role, labels=adm),
                      _pod("k2", "2026-01-01T00:00:00Z", claim=None, ns="kyverno", role=role, labels=adm),
                      _pod("n1", "2026-01-01T00:00:00Z", claim=None, ns="kube-system", host=True, labels={"app": "efs-csi-node"})]}
    spec = "Kyverno|kyverno|app.kubernetes.io/instance=kyverno,app.kubernetes.io/component=admission-controller"
    ok, lines = efs_imds.identities(pods, [f"{spec}|irsa={role}", "EFS nodes|kube-system|app=efs-csi-node|report"])
    assert ok and "cp-staging-use1-kyverno" in lines[0] and "host network" in lines[1] and "the node's role" in lines[1]
    pods["items"][1]["spec"]["containers"][0]["env"] = []  # one pod started before the annotation
    ok, lines = efs_imds.identities(pods, [f"{spec}|irsa={role}"])
    assert not ok and "k2" in lines[0]
    ok, lines = efs_imds.identities(pods, [f"{spec}|irsa=arn:aws:iam::111122223333:role/other"])
    assert not ok
    ok, lines = efs_imds.identities({"items": []}, [f"{spec}|irsa"])
    assert not ok and "no pods" in lines[0]


def test_phase1_the_load_balancer_controller_check():
    dep = {"spec": {"template": {"spec": {"containers": [{"args": ["--cluster-name=c", "--aws-region=us-east-1",
                                                                     "--aws-vpc-id=vpc-1"]}]}}}}
    assert efs_imds.lb_controller(dep, "us-east-1", "vpc-1")[0]
    assert not efs_imds.lb_controller(dep, "us-east-2", "vpc-1")[0]
    assert not efs_imds.lb_controller({}, "us-east-1", "vpc-1")[0]


def test_phase1_the_file_system_policy_check():
    ok, line = efs_imds.fs_policy({})
    assert ok and line.startswith("none:")
    pol = {"Statement": [
        {"Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
        {"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::1:role/cp-staging-use1-efs-csi", "arn:aws:iam::1:role/default-eks-node-group-x"]},
         "Action": ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]}]}
    ok, line = efs_imds.fs_policy({"Policy": json.dumps(pol)})
    assert ok and "TLS required" in line and "cp-staging-use1-efs-csi" in line
    pol["Statement"][1]["Principal"]["AWS"] = "*"
    assert not efs_imds.fs_policy({"Policy": json.dumps(pol)})[0]
    assert not efs_imds.fs_policy({"Policy": json.dumps({"Statement": pol["Statement"][1:]})})[0]


def test_phase1_efs_imds_check_is_a_staging_command_that_fails_on_what_phase_2_would_break():
    header = DEPLOY.splitlines()[1:int(re.search(r"sed -n '2,(\d+)p' \"\$0\"", DEPLOY).group(1))]
    assert any("deploy.sh efs-imds-check [primary|recovery]" in ln for ln in header)
    assert header[-1].startswith("#   ") or header[-1].startswith("#  ")  # the usage text ends on the command list
    assert 'efs-imds-check) efs_imds_check "${arg:-primary}" ;;' in DEPLOY
    body = _function("efs_imds_check")
    assert 'case "$mode" in primary|recovery) ;; *) die' in body
    for what in ('storageclass "$EFS_MOUNT_OPTIONS"', 'mounts "$EFS_MOUNT_OPTIONS"', "describe-file-system-policy",
                 "PolicyNotFound", "identities", "lb-controller", "not-ready", "describe-instances",
                 "HttpPutResponseHopLimit", 'imds_probe_pod "$ours"', "kyverno_role", "exit 1",
                 "Don't apply phase 2"):
        assert what in body, what
    pod = _function("imds_probe_pod")
    assert '"$(restricted_pod "$pod")"' in pod and "netpol_probe.py" in pod and 'netpol_probe.py")" imds >/dev/null' in pod
    assert "--ignore-not-found" in pod


def test_phase1_ci_compiles_the_new_script():
    wf = (ROOT / ".github/workflows/test.yml").read_text()
    infra = re.search(r"^  infra:\n(.*?)(?=^  [a-z-]+:\n)", wf, re.S | re.M).group(1)
    assert "deploy/aws/efs_imds.py" in infra


def test_phase1_docs():
    section = re.search(r"^## EFS and the metadata service\n(.*?)(?=^## )", README, re.S | re.M)
    assert section, "the README section"
    s = section.group(1)
    for what in ("### Phase 1", "### Phase 2", "deploy/aws/deploy.sh efs-imds-check primary",
                 "deploy/aws/deploy.sh efs-imds-check recovery", "terraform plan", "Rollback",
                 "mountOptions", "modify-instance-metadata-options", "delete-file-system-policy",
                 "L-1216C47A"):
        assert what in s, what
    for component in ("Kyverno", "load balancer controller", "External Secrets Operator", "EBS CSI", "EFS CSI",
                      "engine", "CoreDNS", "Prometheus", "gVisor"):
        assert component in s, component
    opened = THREAT[THREAT.index("### Open, needs decision"):THREAT.index("## Dependencies and images")]
    assert "BH3-INFRA-4" not in opened and "IMDS hop limit" not in opened
    assert re.search(r"^\| BH3-INFRA-4 \|", THREAT, re.M)
    row = re.search(r"^\| BH3-INFRA-4 \|.*$", THREAT, re.M).group(0)
    assert "test_phase1_" in row


def test_both_csi_driver_add_ons_are_pinned():
    # Unpinned, an add-on follows AWS's default for the cluster: a plan for an unrelated change moved
    # the EBS driver (v1.68.1 -> v1.69.0) and once the EFS driver to a new major.
    tf = (AWS / "terraform/modules/region/main.tf").read_text()
    staging = (AWS / "terraform/staging/variables.tf").read_text()
    calls = (AWS / "terraform/staging/main.tf").read_text()
    for driver, var in (("aws-ebs-csi-driver", "ebs_csi_addon_version"), ("aws-efs-csi-driver", "efs_csi_addon_version")):
        assert re.search(driver + r"\s*=\s*\{[^}]*addon_version\s*=\s*var\." + var, tf), driver
        m = re.search(r'variable "' + var + r'" \{[^}]*default\s*=\s*"([^"]+)"', staging)
        assert m and re.fullmatch(r"v\d+\.\d+\.\d+-eksbuild\.\d+", m.group(1)), (var, m and m.group(1))
        assert calls.count(f"{var} = var.{var}") == 2, var   # both regions


# ---- phase 2: the file system policy, and hop limit 1 on a second node group ---------------------------

def _node_groups_block(tf: str) -> str:
    return re.search(r"eks_managed_node_groups = merge\((.*?)\n  \)\n", tf, re.S).group(1)


def test_phase2_a_hardened_node_group_at_hop_limit_1_beside_the_old_one():
    tf = _region_tf()
    groups = _node_groups_block(tf)
    # The old group keeps exactly its settings (any change to them would replace its nodes with EKS's
    # surge, beyond the vCPU quota), and only while legacy_node_group is true.
    assert "{ for k, g in { default = local.node_group } : k => g if var.legacy_node_group }" in groups
    assert re.search(r"hardened = merge\(local\.node_group, \{\s*metadata_options = \{[^}]*"
                     r"http_tokens\s*=\s*\"required\"[^}]*http_put_response_hop_limit = 1", groups, re.S)
    assert groups.count("metadata_options") == 1                    # the hardened group's only
    base = re.search(r"node_group = \{(.*?)\n  \}", tf, re.S).group(1)
    for key in ("ami_type", "instance_types", "min_size", "max_size", "desired_size", "subnet_ids", "labels"):
        assert re.search(rf"^\s*{key}\s*=", base, re.M), key           # what the old group had, unchanged
    assert "metadata_options" not in base
    staging = (TF / "staging/main.tf").read_text()
    assert staging.count("legacy_node_group     = var.legacy_node_group") == 2
    assert re.search(r'variable "legacy_node_group" \{[^}]*default\s*=\s*true', (TF / "staging/variables.tf").read_text())


def test_phase2_the_file_system_policy_requires_tls_and_names_who_may_mount():
    tf = _region_tf()
    pol = re.search(r'data "aws_iam_policy_document" "efs" \{(.*?)\n\}\n', tf, re.S).group(1)
    assert 'sid       = "DenyWithoutTls"' in pol and '"aws:SecureTransport"' in pol and 'values   = ["false"]' in pol
    assert '"elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"' in pol
    assert "ClientRootAccess" not in pol
    # The CSI driver's role, and every node group's (both while two exist, the hardened one's after).
    assert "concat([module.efs_csi_irsa.iam_role_arn], [for g in values(module.eks.eks_managed_node_groups) : g.iam_role_arn])" in pol
    res = re.search(r'resource "aws_efs_file_system_policy" "this" \{(.*?)\n\}', tf, re.S).group(1)
    assert "bypass_policy_lockout_safety_check = false" in res and "data.aws_iam_policy_document.efs.json" in res


def _swap_input(primary_on="ip-old-a", ready_new=3, zones_new=("a", "b", "c"), extra=()):
    def node(name, group, zone, ready=True):
        return {"metadata": {"name": name, "labels": {"eks.amazonaws.com/nodegroup": f"{group}-2026120612",
                                                      "topology.kubernetes.io/zone": f"us-east-1{zone}"}},
                "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}]}}
    nodes = [node(f"ip-old-{z}", "default", z) for z in "abc"]
    nodes += [node(f"ip-new-{z}", "hardened", z, ready=i < ready_new) for i, z in enumerate(zones_new)]
    nodes += [node(n, g, z) for n, g, z in extra]

    def pod(name, node, ready=True):
        return {"metadata": {"name": name, "labels": {"cnpg.io/cluster": "engine"}}, "spec": {"nodeName": node},
                "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}]}}
    pods = [pod("engine-1", primary_on), pod("engine-2", "ip-old-b"), pod("engine-3", "ip-new-c")]
    return {"nodes": {"items": nodes}, "pods": {"items": pods}, "primary": "engine-1"}


def _node_swap():
    spec = importlib.util.spec_from_file_location("node_swap", AWS / "node_swap.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_phase2_node_swap_drains_the_primarys_node_last_and_checks_the_new_nodes_first():
    ns = _node_swap()
    out = ns.plan(_swap_input())
    assert out["problems"] == []
    assert out["old"] == ["ip-old-a", "ip-old-b", "ip-old-c"] and out["new"] == ["ip-new-a", "ip-new-b", "ip-new-c"]
    assert out["order"] == ["ip-old-b", "ip-old-c", "ip-old-a"]      # the primary's node last
    # Not 3 ready new nodes: nothing happens.
    assert any("needs 3 ready nodes" in p for p in ns.plan(_swap_input(ready_new=2))["problems"])
    # A zone without a new node: its EBS volumes could not follow.
    assert any("no new node in us-east-1c" in p for p in ns.plan(_swap_input(zones_new=("a", "b", "b")))["problems"])
    # A node in neither group: node-swap doesn't guess.
    assert any("neither group" in p for p in ns.plan(_swap_input(extra=[("ip-other", "gpu", "a")]))["problems"])


def test_phase2_node_swap_switches_the_primary_to_a_ready_instance_on_a_new_node():
    ns = _node_swap()
    data = dict(_swap_input(), draining="ip-old-a")
    assert ns.target(data) == "engine-3"                             # engine-2 is on an old node
    data["pods"]["items"][2]["status"]["conditions"][0]["status"] = "False"
    assert ns.target(data) is None                                   # not ready: no target, no drain


def test_phase2_node_swap_in_deploy_sh_is_ordered_and_forces_nothing():
    body = _function("node_swap")
    assert 'case "$mode" in primary|recovery) ;; *) die' in body
    assert 'node-swap) node_swap "${arg:-}" ;;' in DEPLOY
    i_plan, i_gvisor = body.index('node_swap.py" plan'), body.index('gvisor "$mode"')
    i_cordon, i_switch, i_drain = body.index("kubectl cordon"), body.index("targetPrimary"), body.index("kubectl drain")
    assert i_plan < i_gvisor < i_cordon < i_switch < i_drain         # check, gVisor, cordon, switchover, drain
    assert "--ignore-daemonsets --delete-emptydir-data --timeout=20m" in body
    assert "--force" not in body and "--disable-eviction" not in body
    assert "--subresource=status" in body and 'node_swap.py" target' in body
    assert body.count("node_swap_settle") >= 2                       # after the switchover and after each drain
    header = DEPLOY.splitlines()[1:int(re.search(r"sed -n '2,(\d+)p' \"\$0\"", DEPLOY).group(1))]
    assert any("deploy.sh node-swap <primary|recovery>" in ln for ln in header)


def _phase2_plan():
    spec = importlib.util.spec_from_file_location("phase2_plan", AWS / "phase2_plan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tfplan(*changes):
    return {"resource_changes": [{"address": a, "mode": "managed", "change": {"actions": acts}} for a, acts in changes]
            + [{"address": "module.primary.data.aws_iam_policy_document.efs", "mode": "data", "change": {"actions": ["read"]}}]}


def _group(region, which, n=6):
    names = ["aws_launch_template.this[0]", "aws_eks_node_group.this[0]", "aws_iam_role.this[0]",
             'aws_iam_role_policy_attachment.this["AmazonEKSWorkerNodePolicy"]',
             'aws_iam_role_policy_attachment.this["AmazonEC2ContainerRegistryReadOnly"]',
             'aws_iam_role_policy_attachment.this["AmazonEKS_CNI_Policy"]'][:n]
    return [f'{region}.module.eks.module.eks_managed_node_group["{which}"].{r}' for r in names]


def test_phase2_plan_check_apply_1_allows_only_the_policy_and_the_new_group():
    pp = _phase2_plan()
    good = [(f"{r}.aws_efs_file_system_policy.this", ["create"]) for r in ("module.primary", "module.recovery")]
    good += [(a, ["create"]) for r in ("module.primary", "module.recovery") for a in _group(r, "hardened")]
    changes, bad = pp.check(_tfplan(*good), "add-group")
    assert bad == [] and len(changes) == 14
    # Anything touching the old group, any update, any destroy, or a region missing: refused.
    for extra in ([(_group("module.primary", "default", 1)[0], ["update"])],
                  [("module.primary.module.vpc.aws_vpc.this[0]", ["delete", "create"])],
                  [("module.recovery.aws_s3_bucket.flow_logs", ["update"])]):
        assert pp.check(_tfplan(*good, *extra), "add-group")[1], extra
    assert pp.check(_tfplan(*[g for g in good if not g[0].startswith("module.recovery")]), "add-group")[1]


def test_phase2_plan_check_apply_2_allows_only_the_old_groups_removal_and_the_policy_update():
    pp = _phase2_plan()
    good = [(f"{r}.aws_efs_file_system_policy.this", ["update"]) for r in ("module.primary", "module.recovery")]
    good += [(a, ["delete"]) for r in ("module.primary", "module.recovery") for a in _group(r, "default")]
    assert pp.check(_tfplan(*good), "remove-group")[1] == []
    for extra in ([(_group("module.primary", "hardened", 1)[0], ["delete"])],
                  [("module.primary.module.eks.aws_eks_cluster.this[0]", ["update"])]):
        assert pp.check(_tfplan(*good, *extra), "remove-group")[1], extra
    # Nothing to change at all: the step is done (exit 3, skipped), never "OK".
    import contextlib
    import io
    import sys
    with contextlib.redirect_stdout(io.StringIO()):
        old_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO(json.dumps(_tfplan()))
            assert pp.main(["phase2_plan.py", "remove-group"]) == 3
        finally:
            sys.stdin = old_stdin


def test_phase2_command_applies_only_checked_plans_in_order():
    body = _function("phase2")
    steps = ["phase2_apply add-group", "phase2_wait_nodes recovery", "phase2_wait_nodes primary", "node_swap recovery",
             "node_swap primary", "efs_imds_check recovery", "netpol_check primary", "phase2_apply remove-group"]
    idx = [body.index(s) for s in steps]
    assert idx == sorted(idx), steps                                  # the four steps in order
    assert "-var legacy_node_group=false" in body and "legacy_node_group = false" in body
    apply = _function("phase2_apply")
    i_show, i_check, i_apply = apply.index("terraform show -json"), apply.index("phase2_plan.py"), apply.index("terraform apply")
    assert i_show < i_check < i_apply                                 # checked before any apply
    assert "0) ( cd \"$tf\" && terraform apply -input=false \"$plan\" )" in apply and "3) log" in apply
    assert "-auto-approve" not in apply                               # a saved plan only, never a fresh one
    assert 'phase2) phase2 ;;' in DEPLOY


def test_node_swap_settles_only_when_every_pod_the_checks_judge_is_ready():
    # A pod moved by the last drain was Running but not yet Ready; node-swap went on and the
    # efs-imds-check right after failed on it (staging, 2026-12-06). Both judge the same namespaces now.
    settle = _function("node_swap_settle")
    assert 'netpol_check.py" not-ready "$READY_NAMESPACES"' in settle
    assert '[ -z "$unready" ]' in settle.split("return 0")[0]          # a condition of settling
    check = _function("efs_imds_check")
    assert 'netpol_check.py" not-ready "$READY_NAMESPACES"' in check
    assert re.search(r'^READY_NAMESPACES="\$NS,[a-z,-]+"$', DEPLOY, re.M)
