"""cp-secrets from Secrets Manager through the External Secrets Operator (deploy/aws/README.md,
"Secrets"; deploy/aws/external_secrets.py; terraform/staging/external_secrets.tf).

Offline: the ExternalSecret manifests deploy.sh renders, the chart's second secret, the Terraform
role's scope, and deploy.sh itself against the fake aws, kubectl and helm of test_switchover.py
(the kind rehearsal, which has no AWS, keeps writing cp-secrets itself).
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

from tests.test_switchover import CONFIG, FAKE_AWS, FAKE_HELM, FAKE_KUBECTL, FAKE_OPERATOR, SECRET

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy/aws/deploy.sh"
TF = ROOT / "deploy/aws/terraform"


def _module():
    spec = importlib.util.spec_from_file_location("external_secrets", ROOT / "deploy/aws/external_secrets.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


ESO_CONFIG = {
    **CONFIG,
    "external_secrets": {"enabled": True, "refresh_interval": "1h"},
    "valkey": {"enabled": True},
    "regions": {slot: {**r, "eso_role": f"arn:aws:iam::1:role/cp-staging-{slot}-external-secrets",
                       "drill_role": f"arn:aws:iam::1:role/cp-staging-{slot}-engine-restore-drill"}
                for slot, r in CONFIG["regions"].items()},
}


# ---- the manifests ----------------------------------------------------------------------------------

def _data(doc):
    return {d["secretKey"]: d["remoteRef"]["property"] for d in doc["spec"]["data"]}


def test_the_writer_gets_its_own_store_the_standbys_as_replica_and_its_valkey():
    m = _module()
    store, es = m.manifests(ESO_CONFIG, "primary", "writer")["items"]
    assert store["kind"] == "SecretStore" and store["spec"]["provider"]["aws"] == {"service": "SecretsManager",
                                                                                   "region": "us-east-1"}
    assert "auth" not in store["spec"]["provider"]["aws"]  # the operator's IRSA role, nothing in the cluster
    assert es["kind"] == "ExternalSecret" and es["apiVersion"] == "external-secrets.io/v1"
    assert es["spec"]["target"] == {"name": "cp-secrets", "creationPolicy": "Owner", "deletionPolicy": "Retain"}
    assert es["spec"]["refreshInterval"] == "1h"
    assert {d["remoteRef"]["key"] for d in es["spec"]["data"]} == {"cp-staging"}  # the deploy config's secret_name
    assert _data(es) == {
        "CP_ADMIN_TOKEN": "CP_ADMIN_TOKEN", "CP_MASTER_KEY": "CP_MASTER_KEY", "CP_METRICS_TOKEN": "CP_METRICS_TOKEN",
        "CP_ORIGIN_SECRET": "CP_ORIGIN_SECRET", "CP_DIRECTORY_URL": "DIRECTORY_URL",
        "CP_DATABASE_URL": "PRIMARY_STORE_URL", "CP_REPLICA_URL": "RECOVERY_STORE_URL",
        "CP_VALKEY_URL": "PRIMARY_VALKEY_URL", "CP_VALKEY_TOKEN": "PRIMARY_VALKEY_TOKEN",
    }


def test_the_standby_and_an_emergency_writer_get_no_replica_url():
    m = _module()
    standby = _data(m.manifests(ESO_CONFIG, "recovery", "standby")["items"][1])
    assert standby["CP_DATABASE_URL"] == "RECOVERY_STORE_URL" and "CP_REPLICA_URL" not in standby
    assert standby["CP_VALKEY_URL"] == "RECOVERY_VALKEY_URL"
    assert m.manifests(ESO_CONFIG, "recovery", "standby")["items"][0]["spec"]["provider"]["aws"]["region"] == "us-east-2"
    took_over = _data(m.manifests(ESO_CONFIG, "recovery", "writer", as_writer=True)["items"][1])
    assert "CP_REPLICA_URL" not in took_over and took_over["CP_DATABASE_URL"] == "RECOVERY_STORE_URL"
    back = _data(m.manifests(ESO_CONFIG, "recovery", "writer")["items"][1])
    assert back["CP_REPLICA_URL"] == "PRIMARY_STORE_URL"


def test_without_valkey_no_valkey_keys_are_asked_for():
    """A property the AWS secret doesn't have fails the whole sync: never ask for one it lacks."""
    m = _module()
    data = _data(m.manifests({**ESO_CONFIG, "valkey": {"enabled": False}}, "primary", "writer")["items"][1])
    assert not any(k.startswith("CP_VALKEY") for k in data)


def test_the_mapping_matches_what_deploy_sh_wrote_before():
    """The same keys as deploy.sh's env file (control_plane_secret), from the same properties."""
    sh = SCRIPT.read_text()
    body = sh[sh.index("control_plane_secret() {"):sh.index("# ---- secrets from Secrets Manager")]
    for prop in ("CP_ADMIN_TOKEN", "CP_MASTER_KEY", "CP_METRICS_TOKEN", "DIRECTORY_URL", "CP_ORIGIN_SECRET",
                 "PRIMARY_STORE_URL", "RECOVERY_STORE_URL"):
        assert prop in body, prop
    m = _module()
    for k in ("CP_ADMIN_TOKEN", "CP_MASTER_KEY", "CP_DATABASE_URL", "CP_METRICS_TOKEN", "CP_REPLICA_URL",
              "CP_DIRECTORY_URL", "CP_ORIGIN_SECRET"):
        assert k in m.mapping(ESO_CONFIG, "primary", "writer"), k


def test_manifests_hold_no_secret_values():
    out = json.dumps(_module().manifests(ESO_CONFIG, "primary", "writer"))
    for v in SECRET.values():
        assert v not in out.replace("cp-staging", "")


def test_status_and_checksum():
    m = _module()
    assert m.status({}) == "Unknown -"
    es = {"status": {"refreshTime": "2026-11-28T10:00:00Z",
                     "conditions": [{"type": "Ready", "status": "True", "reason": "SecretSynced"}]}}
    assert m.status(es) == "True 2026-11-28T10:00:00Z SecretSynced"
    a = m.checksum([{"metadata": {"name": "cp-secrets"}, "data": {"K": "dg=="}}])
    b = m.checksum([{"metadata": {"name": "cp-secrets"}, "data": {"K": "dw=="}}])
    assert a != b and len(a) == 16 and "dg" not in a


def test_the_cli_renders_a_list_kubectl_applies(tmp_path):
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps(ESO_CONFIG))
    out = subprocess.run(["python3", str(ROOT / "deploy/aws/external_secrets.py"), "manifests", str(cfg), "primary",
                          "writer"], check=True, capture_output=True, text=True).stdout
    doc = json.loads(out)
    assert doc["kind"] == "List" and [i["kind"] for i in doc["items"]] == ["SecretStore", "ExternalSecret"]


# ---- the chart, Terraform, CI --------------------------------------------------------------------

def test_the_chart_reads_the_cluster_made_half_too():
    chart = ROOT / "deploy/helm/control-plane"
    for f in ("deployment-api.yaml", "deployment-controller.yaml", "job-migrate.yaml"):
        text = (chart / "templates" / f).read_text()
        assert "{{- range .Values.secrets.extraSecrets }}" in text, f
        i = text.index('name: {{ include "cp.secret" . }}')
        assert text.index("range .Values.secrets.extraSecrets") > i, f  # after the main secret
    assert "  extraSecrets: []" in (chart / "values.yaml").read_text()


def test_terraform_role_reads_only_this_deployments_secret_by_exact_arn():
    mod = (TF / "modules/region/external_secrets.tf").read_text()
    assert 'actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]' in mod
    assert "resources = var.external_secrets_secret_arns" in mod
    assert '"*"' not in mod.split("precondition")[0].replace('values   = ["secretsmanager', "")
    assert 'namespace_service_accounts = ["external-secrets:external-secrets"]' in mod
    assert "count   = var.enable_external_secrets ? 1 : 0" in mod
    assert 'variable = "kms:ViaService"' in mod  # a CMK, if one is ever used: only through Secrets Manager
    main = (TF / "staging/main.tf").read_text()
    assert "external_secrets_secret_arns = [local.control_plane_secret_arns.primary]" in main
    assert "external_secrets_secret_arns = [local.control_plane_secret_arns.recovery]" in main
    assert main.count("enable_external_secrets      = var.enable_external_secrets") == 2
    assert "eso_role      = module.primary.external_secrets_role_arn" in main
    st = (TF / "staging/external_secrets.tf").read_text()
    assert re.search(r'variable "enable_external_secrets" \{[^}]*default\s*=\s*true', st, re.S)
    assert 'replace(aws_secretsmanager_secret.control_plane.arn, ":${var.primary_region}:", ":${var.recovery_region}:")' in st
    # The credentials secret uses the AWS managed key: no kms grant needed.
    assert "kms_key_id" not in (TF / "staging/main.tf").read_text().split('resource "aws_secretsmanager_secret" "control_plane"')[1].split("}")[0]


def test_the_operator_is_pinned_and_scanned():
    sh = SCRIPT.read_text()
    assert re.search(r'^ESO_CHART_VERSION="\$\{ESO_CHART_VERSION:-2\.15\.0\}"$', sh, re.M)
    img = re.search(r'^ESO_IMAGE="\$\{ESO_IMAGE:-(\S+)\}"$', sh, re.M).group(1)
    assert re.fullmatch(r"ghcr\.io/external-secrets/external-secrets:v2\.15\.0@sha256:[0-9a-f]{64}", img)
    wf = (ROOT / ".github/workflows/test.yml").read_text()
    assert "MAILPIT\\|POSTFIX\\|ESO" in wf  # the security job's image list
    assert "scopedNamespace" in sh and "scopedRBAC=true" in sh


# ---- deploy.sh, against fakes ------------------------------------------------------------------------

LOGGED_AWS = FAKE_AWS.replace("a = sys.argv[1:]\n", 'a = sys.argv[1:]\nopen(os.environ["FAKE_LOG"], "a").write(json.dumps({"aws": a}) + "\\n")\n', 1)

ESO_KUBECTL = FAKE_KUBECTL.replace(
    'src = a[i + 1] if x == "--patch-file" and i + 1 < len(a) else (x.split("=", 2)[-1] if x.startswith("--from-file=") else None)',
    'src = a[i + 1] if x in ("--patch-file", "-f") and i + 1 < len(a) else (x.split("=", 2)[-1] if x.startswith(("--from-file=", "--from-env-file=")) else None)',
).replace(
    'files[x.split("=")[1] if x.startswith("--from-file=") else "patch"] = open(src).read()',
    'files[x.split("=")[1] if x.startswith("--from-file=") else ("env" if x.startswith("--from-env-file=") else "patch")] = open(src).read()',
).replace("log(stdin=stdin[:4000], files=files)", "log(stdin=stdin, files=files)").replace(
    'elif a[0] == "get" and "secret" in a and "jsonpath" in joined:', '''elif a[0] == "logs" and any(x.startswith("job/restore-drill") for x in a):
    print("RESTORE-DRILL-OK rto=812.0s")
    print("RESTORE-DRILL-RESULT " + json.dumps({"passed": True, "rto_s": 812.0, "measured": {}, "details": {"mode": "standby"}}))
elif a[:3] == ["get", "externalsecret", "cp-secrets"] and "json" in a:
    n = st.get("syncs", 0)
    print(json.dumps({"status": {"refreshTime": f"2026-11-28T10:00:{n:02d}Z",
                                 "conditions": [{"type": "Ready", "status": "True", "reason": "SecretSynced"}]}}))
elif a[:2] == ["annotate", "externalsecret"]:
    st["syncs"] = st.get("syncs", 0) + 1; save()
elif a[:3] == ["get", "externalsecret", "cp-secrets"]:
    print("externalsecret.external-secrets.io/cp-secrets" if st.get("eso") else "", end="")
elif a[0] == "get" and "secret" in a and "ownerReferences" in joined:
    print(st.get("owner", ""), end="")
elif a[0] == "get" and "secret" in a and "jsonpath" in joined:''')


def _make_fake(tmp_path):
    """The fakes, with what the operator and the restore drill need: an ExternalSecret that syncs
    when asked, the owner of cp-secrets, a drill job's log, and whole manifests on stdin."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name, body in (("aws", LOGGED_AWS), ("kubectl", ESO_KUBECTL), ("helm", FAKE_HELM)):
        (bin_ / name).write_text(body)
        (bin_ / name).chmod(0o755)
    state = tmp_path / "state"
    state.mkdir()
    logf = tmp_path / "calls.jsonl"
    logf.touch()

    class Fake:
        def cluster(self, slot, **kv):
            path = state / f"cp-staging-{slot}.json"
            cur = json.loads(path.read_text()) if path.exists() else {}
            cur.update(kv)
            path.write_text(json.dumps(cur))

        def run(self, *args, config=ESO_CONFIG, check=True, input=None):
            env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_STATE": str(state),
                   "FAKE_LOG": str(logf), "FAKE_CONFIG": json.dumps(config), "FAKE_SECRET": json.dumps(SECRET),
                   "FAKE_TAG": "v1", "FAKE_DOWN": "", "CP_YES": "1", "CHART_CACHE": str(state / "charts"),
                   # the fake helm writes stand-in charts: unpinned here, pins tested in test_deploy_charts
                   "CNPG_CHART_SHA256": "", "LBC_CHART_SHA256": "", "ESO_CHART_SHA256": "",
                   # no Kyverno in the fake cluster: the admission policies are tested in test_admission_policies
                   "CP_POLICY_MODE": "off", "STRATA_CACHE": "0", "CNPG_OPERATOR_IMAGE": FAKE_OPERATOR}
            env.pop("GITHUB_ACTIONS", None)
            r = subprocess.run(["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True,
                               **({"input": input} if input is not None else {"stdin": subprocess.DEVNULL}),
                               timeout=120)
            if check:
                assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
            return r

        def calls(self):
            return [json.loads(x) for x in logf.read_text().splitlines()]

    return Fake()


@pytest.fixture
def fake(tmp_path):
    return _make_fake(tmp_path)


def _helm(calls, release):
    return [c["helm"] for c in calls if "helm" in c and "upgrade" in c["helm"] and release in c["helm"]]


def test_a_staging_deploy_installs_the_operator_and_lets_it_own_cp_secrets(fake):
    fake.cluster("primary", owner="cp-secrets")  # already the operator's
    fake.run("primary", "--image", "v1")
    calls = fake.calls()
    (eso,) = _helm(calls, "external-secrets")
    assert any(x.endswith("/external-secrets-2.15.0.tgz") for x in eso)  # the pinned chart, downloaded
    assert "serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=arn:aws:iam::1:role/cp-staging-primary-external-secrets" in eso
    assert any(x.startswith("image.tag=v2.15.0@sha256:") for x in eso)
    assert "scopedNamespace=cp" in eso and "installCRDs=true" in eso
    # The operator's ExternalSecret and SecretStore, then a sync it is asked for and waited on.
    applied = [c for c in calls if c.get("argv", [])[:1] == ["apply"] and '"kind": "ExternalSecret"' in c.get("files", {}).get("patch", "")]
    assert len(applied) == 1
    doc = json.loads(applied[0]["files"]["patch"])
    assert _data(doc["items"][1])["CP_REPLICA_URL"] == "RECOVERY_STORE_URL"
    assert any(c.get("argv", [])[:2] == ["annotate", "externalsecret"] for c in calls)
    # deploy.sh writes only the cluster-made half, never cp-secrets itself ...
    created = [c for c in calls if c.get("argv", [])[:3] == ["create", "secret", "generic"]]
    assert not any("cp-secrets" in c["argv"] for c in created)
    cluster = next(c for c in created if "cp-secrets-cluster" in c["argv"])
    env = cluster["files"]["env"]
    assert "CP_MERCURY_ADMIN_URL=" in env and "CP_DATAPLANE_TOKEN=" in env
    for k in ("CP_ADMIN_TOKEN", "CP_MASTER_KEY", "CP_DATABASE_URL", "CP_METRICS_TOKEN", "CP_ORIGIN_SECRET"):
        assert k not in env, k
    # ... and the chart reads both, restarting the pods when a value changes.
    (cp,) = [h for h in _helm(calls, "cp") if any(x.startswith("region=") for x in h)]
    assert "secrets.extraSecrets[0]=cp-secrets-cluster" in cp
    assert any(x.startswith("podAnnotations.secrets-checksum=") for x in cp)
    for v in SECRET.values():
        assert not any(v in x for c in calls for x in c.get("argv", []) + c.get("helm", []) + c.get("aws", [])
                       if x != "cp-staging"), v


def test_the_standby_never_reads_the_secret_itself(fake):
    fake.cluster("primary", topology={"writer": "primary", "epoch": "1"})
    fake.cluster("recovery", topology={"writer": "primary", "epoch": "1"}, owner="cp-secrets")
    fake.run("recovery", "--image", "v1")
    calls = fake.calls()
    assert not any(c.get("aws", [])[:2] == ["secretsmanager", "get-secret-value"] for c in calls)
    doc = next(json.loads(c["files"]["patch"]) for c in calls
               if c.get("argv", [])[:1] == ["apply"] and '"kind": "ExternalSecret"' in c.get("files", {}).get("patch", ""))
    assert "CP_REPLICA_URL" not in _data(doc["items"][1]) and doc["items"][0]["spec"]["provider"]["aws"]["region"] == "us-east-2"


def test_a_cp_secrets_deploy_sh_wrote_is_handed_to_the_operator(fake):
    fake.run("primary", "--image", "v1")  # no owner: written by deploy.sh before
    calls = fake.calls()
    i = next(i for i, c in enumerate(calls) if c.get("argv", [])[:3] == ["delete", "secret", "cp-secrets"])
    j = next(i for i, c in enumerate(calls) if c.get("argv", [])[:1] == ["apply"]
             and '"kind": "ExternalSecret"' in c.get("files", {}).get("patch", ""))
    k = next(i for i, c in enumerate(calls) if c.get("argv", [])[:3] == ["create", "secret", "generic"]
             and "cp-secrets-cluster" in c["argv"])
    assert k < i < j  # the cluster-made half is kept first


def test_with_enable_external_secrets_false_deploy_sh_writes_cp_secrets_as_before(fake):
    off = {**ESO_CONFIG, "external_secrets": {"enabled": False}}
    fake.cluster("primary", eso=True)  # it was on: the operator lets go first
    fake.run("primary", "--image", "v1", config=off)
    calls = fake.calls()
    assert not _helm(calls, "external-secrets")
    orphan = next(i for i, c in enumerate(calls) if c.get("argv", [])[:3] == ["delete", "externalsecret", "cp-secrets"])
    assert "--cascade=orphan" in calls[orphan]["argv"]
    created = next(i for i, c in enumerate(calls) if c.get("argv", [])[:3] == ["create", "secret", "generic"]
                   and "cp-secrets" in c["argv"])
    assert orphan < created
    assert f"CP_ADMIN_TOKEN={SECRET['CP_ADMIN_TOKEN']}" in calls[created]["files"]["env"]
    (cp,) = [h for h in _helm(calls, "cp") if any(x.startswith("region=") for x in h)]
    assert not any("extraSecrets" in x for x in cp)


def test_the_rehearsal_keeps_writing_cp_secrets(fake):
    fake.run("rehearsal")
    calls = fake.calls()
    assert not _helm(calls, "external-secrets")
    assert not any("externalsecret" in c.get("argv", []) for c in calls)
    assert any(c.get("argv", [])[:3] == ["create", "secret", "generic"] and "cp-secrets" in c["argv"] for c in calls)


def test_rotate_syncs_now_and_restarts_the_control_plane(fake):
    fake.run("rotate", "primary")
    calls = fake.calls()
    sync = next(i for i, c in enumerate(calls) if c.get("argv", [])[:2] == ["annotate", "externalsecret"])
    restart = next(i for i, c in enumerate(calls) if c.get("argv", [])[:2] == ["rollout", "restart"]
                   and "deploy/cp-control-plane-api" in c["argv"])
    assert sync < restart and "deploy/cp-control-plane-controller" in calls[restart]["argv"]
    assert any(c.get("argv", [])[:4] == ["create", "secret", "generic", "cp-metrics-token"] for c in calls)
    assert all(c.get("ctx") == "cp-staging-primary" for c in calls if c.get("argv", [])[:1] == ["rollout"])


def test_the_assistant_key_joins_the_cluster_made_half_with_the_operator(fake):
    fake.run("assistant-key", "primary", input="sk-ant-test-key\n")
    calls = fake.calls()
    patched = [c for c in calls if c.get("argv", [])[:2] == ["patch", "secret"]]
    assert patched and all("cp-secrets-cluster" in c["argv"] for c in patched)  # cp-secrets is the operator's
    assert not any("sk-ant-test-key" in x for c in calls for x in c.get("argv", []))
