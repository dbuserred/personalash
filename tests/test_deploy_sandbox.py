"""Sandbox workers and gVisor, as deployed (static): the chart (sandbox.yaml, the API's and the
controller's wiring), the values (off by default, on in staging under runc, gVisor in the kind
rehearsal), the workers' NetworkPolicy, the engine's admission of them, gVisor's RuntimeClass and
installer (pins, checksums, a safe containerd restart), the rehearsal's shared volume, and the
order deploy.sh does things in. The protocol and the workers' behaviour: tests/test_sandbox_worker.py.
"""
from __future__ import annotations

import base64
import datetime as dt
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy/helm/control-plane"
K8S = ROOT / "deploy/aws/k8s"
DEPLOY = (ROOT / "deploy/aws/deploy.sh").read_text()
needs_helm = pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")

STAGING = ["-f", "deploy/aws/values-staging.yaml"]
REHEARSAL = [*STAGING, "-f", "deploy/aws/values-rehearsal.yaml"]


def _render(*values: str) -> list[dict]:
    out = subprocess.run(["helm", "template", "cp", str(CHART), "-n", "cp", *values,
                          "--set-string", "secrets.values.CP_MASTER_KEY=x"],
                         cwd=ROOT, check=True, capture_output=True, text=True).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def _obj(docs, kind, name):
    return next(d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name)


def _env(container) -> dict:
    return {e["name"]: e for e in container.get("env", [])}


def _function(name: str) -> str:
    body = DEPLOY[DEPLOY.index(f"\n{name}() {{"):]
    return body[:body.index("\n}\n") + 3]


# ---- the chart -----------------------------------------------------------------------------------------

@needs_helm
def test_off_by_default_nothing_changes():
    docs = _render("-f", "deploy/helm/control-plane/values-kind.yaml")
    assert not [d for d in docs if "sandbox" in d["metadata"]["name"]]
    for comp in ("api", "controller"):
        c = _obj(docs, "Deployment", f"cp-control-plane-{comp}")["spec"]["template"]["spec"]["containers"][0]
        assert not {"CP_SANDBOX_URL", "CP_SANDBOX_TOKEN"} & set(_env(c))
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    assert values["sandbox"]["enabled"] is False and values["sandbox"]["runtimeClassName"] == ""
    assert values["api"]["resources"]["limits"]["memory"] == "2Gi"  # the API's own limit stays


@needs_helm
def test_on_the_api_and_controller_send_work_to_the_workers():
    docs = _render(*STAGING)
    secret = _obj(docs, "Secret", "cp-control-plane-sandbox")
    assert len(base64.b64decode(secret["data"]["token"])) == 48
    for comp in ("api", "controller"):
        env = _env(_obj(docs, "Deployment", f"cp-control-plane-{comp}")["spec"]["template"]["spec"]["containers"][0])
        assert env["CP_SANDBOX_URL"]["value"] == "http://cp-control-plane-sandbox.cp.svc:8090"
        assert env["CP_SANDBOX_TOKEN"]["valueFrom"] == {"secretKeyRef": {"name": "cp-control-plane-sandbox", "key": "token"}}
    svc = _obj(docs, "Service", "cp-control-plane-sandbox")
    assert svc["spec"]["ports"] == [{"name": "http", "port": 8090, "targetPort": "http"}]
    # dbt goes to the dbt workers, with their own token: the controller only (TM-SANDBOX-11).
    for key in ("token", "dbt-token", "metrics-token"):
        assert len(base64.b64decode(secret["data"][key])) == 48
    assert len({secret["data"][k] for k in ("token", "dbt-token", "metrics-token")}) == 3
    ctl = _env(_obj(docs, "Deployment", "cp-control-plane-controller")["spec"]["template"]["spec"]["containers"][0])
    assert ctl["CP_SANDBOX_DBT_URL"]["value"] == "http://cp-control-plane-sandbox-dbt.cp.svc:8090"
    assert ctl["CP_SANDBOX_DBT_TOKEN"]["valueFrom"] == {"secretKeyRef": {"name": "cp-control-plane-sandbox", "key": "dbt-token"}}
    api = _env(_obj(docs, "Deployment", "cp-control-plane-api")["spec"]["template"]["spec"]["containers"][0])
    assert not {"CP_SANDBOX_DBT_URL", "CP_SANDBOX_DBT_TOKEN"} & set(api)
    assert _obj(docs, "Service", "cp-control-plane-sandbox-dbt")["spec"]["selector"]["app.kubernetes.io/component"] == "sandbox-dbt"


@needs_helm
def test_a_worker_holds_nothing_of_the_platforms():
    docs = _render(*STAGING)
    dep = _obj(docs, "Deployment", "cp-control-plane-sandbox")
    spec = dep["spec"]["template"]["spec"]
    assert dep["spec"]["replicas"] == 2
    assert spec["automountServiceAccountToken"] is False and spec["enableServiceLinks"] is False
    assert spec["serviceAccountName"] == "cp-control-plane-sandbox"
    assert _obj(docs, "ServiceAccount", "cp-control-plane-sandbox")["automountServiceAccountToken"] is False
    assert "runtimeClassName" not in spec  # staging: runc until CI has proved gVisor's installer
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert spec["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    (c,) = spec["containers"]
    assert c["args"] == ["sandbox-worker"]
    assert "envFrom" not in c  # never the control plane's secret
    env = _env(c)
    assert "CP_SANDBOX_TOKEN" not in env and env["CP_SANDBOX_TOKEN_FILE"]["value"] == "/var/run/secrets/cp-sandbox/token"
    assert not [e for e in c["env"] if "valueFrom" in e]  # no secret as an environment variable
    assert env["CP_SANDBOX_KIND"]["value"] == "analytics" and env["CP_SANDBOX_DBT_SLOTS"]["value"] == "0"
    assert c["securityContext"]["readOnlyRootFilesystem"] is True
    assert c["securityContext"]["allowPrivilegeEscalation"] is False
    assert c["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    assert c["readinessProbe"]["httpGet"] == {"path": "/healthz", "port": "http"}
    # Sized from the 768 MB runner budget: 3Gi = the worker's 512 MB + 3 runners (no dbt here);
    # scratch space bounded (TM-SANDBOX-12).
    assert c["resources"] == {"requests": {"cpu": "250m", "memory": "1Gi", "ephemeral-storage": "256Mi"},
                              "limits": {"memory": "3Gi", "ephemeral-storage": "2Gi"}}
    from control_plane import sandbox

    assert sandbox.analytics_slots(3 * 1024 ** 3, 1) == 2 and sandbox.analytics_slots(3 * 1024 ** 3, 0) == 3
    # Only the sessions (read-write) and the datasets (read-only) of the data volume.
    mounts = {m["mountPath"]: m for m in c["volumeMounts"]}
    assert mounts["/data/analytics"]["subPath"] == "analytics" and not mounts["/data/analytics"].get("readOnly")
    assert mounts["/data/datasets"]["subPath"] == "datasets" and mounts["/data/datasets"]["readOnly"] is True
    assert not [m for m in c["volumeMounts"] if m["name"] == "data" and "subPath" not in m]
    vols = {v["name"]: v for v in spec["volumes"]}
    assert vols["token"]["secret"]["items"] == [{"key": "token", "path": "token"}]
    # The workers' own metrics token, never the API's (TM-SANDBOX-15).
    assert vols["metrics-token"]["secret"] == {"secretName": "cp-control-plane-sandbox", "defaultMode": 0o440,
                                               "optional": True, "items": [{"key": "metrics-token", "path": "token"}]}
    assert vols["tmp"]["emptyDir"] == {"sizeLimit": "1Gi"}
    assert not [v for v in spec["volumes"] if "hostPath" in v]
    # The namespace's admission rules: every container with CPU and memory requests, non-root, no
    # escalation, no capabilities, a read-only root; no host namespaces or ports.
    assert not {"hostPID", "hostIPC", "hostNetwork"} & set(spec)
    for x in (*spec["initContainers"], *spec["containers"]):
        assert {"cpu", "memory"} <= set(x["resources"]["requests"]), x["name"]
        assert x["securityContext"]["readOnlyRootFilesystem"] is True and x["securityContext"]["allowPrivilegeEscalation"] is False
        assert x["securityContext"]["capabilities"] == {"drop": ["ALL"]}
        assert not [port for port in x.get("ports", []) if "hostPort" in port]
    # Their own name label: the policies that admit the control plane's pods don't admit them.
    labels = dep["spec"]["template"]["metadata"]["labels"]
    assert labels["app.kubernetes.io/name"] == "control-plane-sandbox"


@needs_helm
def test_the_dbt_workers_hold_no_data_at_all():
    docs = _render(*STAGING)
    dep = _obj(docs, "Deployment", "cp-control-plane-sandbox-dbt")
    spec = dep["spec"]["template"]["spec"]
    assert dep["spec"]["replicas"] == 2 and spec["automountServiceAccountToken"] is False
    assert spec["enableServiceLinks"] is False and "initContainers" not in spec
    (c,) = spec["containers"]
    env = _env(c)
    assert env["CP_SANDBOX_KIND"]["value"] == "dbt" and env["CP_SANDBOX_DBT_SLOTS"]["value"] == "1"
    assert env["CP_DBT_WORK_DIR"]["value"] == "/tmp/dbt" and "CP_SANDBOX_TOKEN" not in env
    assert not [e for e in c["env"] if "valueFrom" in e] and "envFrom" not in c
    # No data volume, no claim: nothing of any tenant's.
    assert {v["name"] for v in spec["volumes"]} == {"tmp", "token", "metrics-token"}
    assert {m["mountPath"] for m in c["volumeMounts"]} == {"/tmp", "/var/run/secrets/cp-sandbox", "/var/run/secrets/cp-metrics"}
    vols = {v["name"]: v for v in spec["volumes"]}
    assert vols["token"]["secret"]["items"] == [{"key": "dbt-token", "path": "token"}]
    assert vols["tmp"]["emptyDir"] == {"sizeLimit": "5Gi"}
    assert c["resources"]["limits"]["ephemeral-storage"] == "6Gi"
    assert {"cpu", "memory"} <= set(c["resources"]["requests"])
    assert c["securityContext"] == {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]}}
    assert spec["securityContext"]["runAsNonRoot"] is True
    labels = dep["spec"]["template"]["metadata"]["labels"]
    assert labels["app.kubernetes.io/name"] == "control-plane-sandbox" and labels["app.kubernetes.io/component"] == "sandbox-dbt"
    assert _obj(docs, "PodDisruptionBudget", "cp-control-plane-sandbox-dbt")["spec"]["selector"]["matchLabels"] == {
        "app.kubernetes.io/name": "control-plane-sandbox", "app.kubernetes.io/instance": "cp",
        "app.kubernetes.io/component": "sandbox-dbt"}


@needs_helm
def test_the_workers_network_policy():
    docs = _render(*STAGING)
    pol = _obj(docs, "NetworkPolicy", "cp-control-plane-sandbox")["spec"]
    assert pol["policyTypes"] == ["Ingress", "Egress"]
    assert pol["podSelector"]["matchLabels"]["app.kubernetes.io/name"] == "control-plane-sandbox"
    jobs, prom = pol["ingress"]
    assert jobs["ports"] == prom["ports"] == [{"port": 8090, "protocol": "TCP"}]
    froms = [p["podSelector"]["matchLabels"] for p in jobs["from"]]
    assert froms == [{"app.kubernetes.io/name": "control-plane", "app.kubernetes.io/instance": "cp",
                      "app.kubernetes.io/component": c} for c in ("api", "controller")]
    assert prom["from"] == [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "cp-monitoring"}},
                             "podSelector": {"matchLabels": {"app": "prometheus"}}}]
    # The analytics workers reach nothing at all, not even DNS (TM-SANDBOX-11).
    assert pol["egress"] == []
    assert "ipBlock" not in yaml.safe_dump(pol)
    # The dbt workers: jobs from the controller only; out to DNS and the engine's 5432 only.
    dpol = _obj(docs, "NetworkPolicy", "cp-control-plane-sandbox-dbt")["spec"]
    assert dpol["policyTypes"] == ["Ingress", "Egress"]
    assert dpol["podSelector"]["matchLabels"]["app.kubernetes.io/component"] == "sandbox-dbt"
    jobs, prom = dpol["ingress"]
    assert [p["podSelector"]["matchLabels"]["app.kubernetes.io/component"] for p in jobs["from"]] == ["controller"]
    dns, engine = dpol["egress"]
    assert dns["ports"] == [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]
    assert dns["to"][0]["podSelector"] == {"matchLabels": {"k8s-app": "kube-dns"}}
    assert engine == {"to": [{"podSelector": {"matchLabels": {"cnpg.io/cluster": "engine"}}}],
                      "ports": [{"port": 5432, "protocol": "TCP"}]}
    assert "ipBlock" not in yaml.safe_dump(dpol)  # nowhere outside the cluster, not even the metadata service


@needs_helm
def test_the_rehearsal_runs_the_workers_under_gvisor_on_a_shared_volume():
    docs = _render(*REHEARSAL)
    spec = _obj(docs, "Deployment", "cp-control-plane-sandbox")["spec"]["template"]["spec"]
    assert spec["runtimeClassName"] == "gvisor"
    pvc = _obj(docs, "PersistentVolumeClaim", "cp-control-plane-data")["spec"]
    pv = yaml.safe_load((K8S / "rehearsal-shared-volume.yaml").read_text())
    assert pvc["storageClassName"] == pv["spec"]["storageClassName"] == "cp-rehearsal-shared"
    assert pvc["accessModes"] == pv["spec"]["accessModes"] == ["ReadWriteMany"]
    assert pv["spec"]["claimRef"] == {"namespace": "cp", "name": "cp-control-plane-data"}
    assert pv["spec"]["hostPath"] == {"path": "/var/lib/cp-shared", "type": "Directory"}
    # deploy.sh reads the runtime the chart will ask for from the same render.
    fn = _function("sandbox_runtime")
    for values, want in ((REHEARSAL, "gvisor"), (STAGING, "")):
        out = subprocess.run(["bash", "-c", f'CHART="{CHART}"; NS=cp\n{fn}\nsandbox_runtime "$@"', "x", *values],
                             cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
        assert out == want


@needs_helm
def test_workers_need_the_shared_volume():
    r = subprocess.run(["helm", "template", "cp", str(CHART), *STAGING, "--set", "persistence.enabled=false"],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode != 0 and "persistence.enabled" in r.stderr


def test_the_values_say_where_gvisor_is_on():
    staging = yaml.safe_load((ROOT / "deploy/aws/values-staging.yaml").read_text())["sandbox"]
    assert staging["enabled"] is True and staging["runtimeClassName"] == ""
    assert staging["replicas"] == 2
    assert staging["resources"]["requests"] == {"cpu": "250m", "memory": "1Gi", "ephemeral-storage": "256Mi"}
    assert staging["dbt"]["replicas"] == 2 and staging["dbt"]["slots"] == 1
    assert "rehearsal has proved" in (ROOT / "deploy/aws/values-staging.yaml").read_text()
    rehearsal = yaml.safe_load((ROOT / "deploy/aws/values-rehearsal.yaml").read_text())
    assert rehearsal["sandbox"]["enabled"] is True and rehearsal["sandbox"]["runtimeClassName"] == "gvisor"
    assert rehearsal["persistence"]["enabled"] is True


def test_the_chart_template_keeps_the_token_and_the_selector_apart():
    tpl = (CHART / "templates/sandbox.yaml").read_text()
    assert 'lookup "v1" "Secret"' in tpl and "randAlphaNum 48" in tpl  # made once, kept on upgrades
    helpers = (CHART / "templates/_helpers.tpl").read_text()
    client = helpers[helpers.index('define "cp.sandboxClientEnv"'):]
    assert client.index("if .Values.sandbox.enabled") < client.index("CP_SANDBOX_URL")
    for t in ("deployment-api.yaml", "deployment-controller.yaml"):
        assert 'include "cp.sandboxClientEnv"' in (CHART / "templates" / t).read_text()


# ---- gVisor: the RuntimeClass and its installer ----------------------------------------------------

def _gvisor():
    docs = [d for d in yaml.safe_load_all((K8S / "gvisor.yaml").read_text()) if d]
    return _obj(docs, "RuntimeClass", "gvisor"), _obj(docs, "DaemonSet", "cp-gvisor-installer")


def test_the_runtime_class():
    rc, ds = _gvisor()
    assert rc["handler"] == "runsc"
    assert rc["scheduling"]["nodeSelector"] == {"cp.sandbox/gvisor": "true"}
    assert set(rc["overhead"]["podFixed"]) == {"cpu", "memory"}
    assert ds["spec"]["template"]["spec"]["nodeSelector"]["cp.sandbox/gvisor"] == "true"
    # The chart asks for it by that name.
    assert "runtimeClassName: gvisor" in (ROOT / "deploy/aws/values-rehearsal.yaml").read_text()


PIN = re.compile(r"^[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}$")


def test_the_installer_is_pinned_and_verifies_what_it_installs():
    _, ds = _gvisor()
    spec = ds["spec"]["template"]["spec"]
    (init,), (main,) = spec["initContainers"], spec["containers"]
    for c in (init, main):
        assert PIN.match(c["image"]), c["image"]
    check = yaml.safe_load((K8S / "gvisor-check.yaml").read_text())
    assert check["spec"]["containers"][0]["image"] == init["image"]
    assert check["spec"]["runtimeClassName"] == "gvisor"
    script = init["args"][0]
    version = re.search(r"^VERSION=(\d{8})\.(\d+)$", script, re.M)
    assert version, "gVisor's release, by version"
    released = dt.datetime.strptime(version.group(1), "%Y%m%d").date()
    assert released <= dt.date(2026, 12, 3) - dt.timedelta(days=14)  # at least two weeks old when pinned
    assert 'URL="https://storage.googleapis.com/gvisor/releases/release/$VERSION/x86_64/gvisor.tar.bz2"' in script
    sums = dict(re.findall(r"^(SHA512_\w+)=([0-9a-f]+)$", script, re.M))
    assert set(sums) == {"SHA512_TARBALL", "SHA512_RUNSC", "SHA512_SHIM", "SHA512_SENTRY"}
    assert all(len(v) == 128 for v in sums.values())
    for name in sums:  # each one checked, before anything reaches the node
        assert f'= "${name}" ] || die' in script
    assert script.index('"$SHA512_TARBALL" ] || die') < script.index("tar -xjf")
    assert script.index('"$SHA512_SENTRY" ] || die') < script.index('put "$DEST.tmp/')
    assert 'die "$f: the copy on the node differs"' in script  # and each copy checked again
    assert "--proto '=https'" in script and "--tlsv1.2" in script
    assert script.startswith("set -eu\n")
    r = subprocess.run(["sh", "-n"], input=script, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_the_installer_restarts_containerd_only_safely():
    _, ds = _gvisor()
    script = ds["spec"]["template"]["spec"]["initContainers"][0]["args"][0]
    order = [script.index(s) for s in (
        'if cmp -s "$W/old.toml" "$W/new.toml"',               # unchanged: no restart at all
        'host containerd -c "$NEW" config dump',                # containerd accepts the new file
        "[ \"$killmode\" = KillMode=process ] ||",              # a restart stops only containerd itself
        'tasks > "$W/before"',
        'host cp -p "$CONF" "$BACKUP"',
        "host systemctl restart containerd",
        'tasks > "$W/after"',
        'comm -23 "$W/before" "$W/after"',                      # every container still runs, same PID
    )]
    assert order == sorted(order)
    assert 'host cp -p "$BACKUP" "$CONF"' in script  # containerd didn't come back: the old file returns
    for key in ('plugins."io.containerd.grpc.v1.cri".containerd.runtimes', 'plugins."io.containerd.cri.v1.runtime".containerd.runtimes'):
        assert key in script  # config version 2 (AL2023, kind) and 3
    for setting in ('platform = "systrap"', 'directfs = "true"', 'overlay2 = "root:self"'):
        assert setting in script
    assert "# BEGIN cp-gvisor" in script and "# END cp-gvisor" in script
    assert ds["spec"]["updateStrategy"]["rollingUpdate"]["maxUnavailable"] == 1  # one node at a time


def test_only_the_installers_init_container_is_privileged_and_says_why():
    _, ds = _gvisor()
    meta, spec = ds["metadata"], ds["spec"]["template"]["spec"]
    assert meta["namespace"] == "kube-system"
    assert spec["hostPID"] is True and not spec.get("hostNetwork") and not spec.get("hostIPC")
    assert not [v for v in spec["volumes"] if "hostPath" in v]  # nsenter, not the node's files mounted
    assert spec["automountServiceAccountToken"] is False
    (init,), (main,) = spec["initContainers"], spec["containers"]
    assert init["securityContext"]["privileged"] is True and init["securityContext"]["readOnlyRootFilesystem"] is True
    sc = main["securityContext"]
    assert sc["runAsNonRoot"] is True and sc["allowPrivilegeEscalation"] is False
    assert sc["capabilities"] == {"drop": ["ALL"]} and not sc.get("privileged")
    tmpl = ds["spec"]["template"]["metadata"]
    assert tmpl["labels"]["policies.strata/managed"] == "true"  # the cluster's admission policies
    assert tmpl["annotations"]["policies.strata/exception"] and len(tmpl["annotations"]["policies.strata/exception-reason"]) >= 20
    notes = {k.split("/", 1)[1]: v for k, v in meta["annotations"].items() if k.startswith("ignore-check.kube-linter.io/")}
    assert set(notes) == {"privileged-container", "privilege-escalation-container", "run-as-non-root", "host-pid"}
    assert all(len(v) >= 30 for v in notes.values())


# ---- deploy.sh and CI ------------------------------------------------------------------------------

def test_deploy_installs_and_proves_gvisor_before_the_chart():
    cp = _function("control_plane")
    assert cp.index('sandbox_runtime "${values[@]}" "${sets[@]}"') < cp.index('|| gvisor "$mode"') \
        < cp.index('helm upgrade --install cp "$CHART"')
    g = _function("gvisor")
    assert g.index("cp.sandbox/gvisor=true") < g.index('kubectl apply -f "$HERE/k8s/gvisor.yaml"') \
        < g.index("rollout status -n kube-system ds/cp-gvisor-installer") < g.index("gvisor_check")
    check = _function("gvisor_check")
    assert "k8s/gvisor-check.yaml" in check and "grep -q 'gvisor'" in check
    assert 'die "a pod with runtimeClassName gvisor didn\'t run under gVisor' in check
    d = _function("deploy")
    assert d.index("rehearsal_shared_volume") < d.index('control_plane "$mode" "$image"')
    assert "sandbox-check) sandbox_check" in DEPLOY
    sc = _function("sandbox_check")
    assert '<"$HERE/k8s/sandbox_check.py"' in sc  # on stdin: the token stays in the pod's environment


def test_the_rehearsal_checks_the_workers_and_kind_shares_a_directory():
    wf = (ROOT / ".github/workflows/test.yml").read_text()
    job = wf[wf.index("\n  staging-rehearsal:"):]
    nxt = re.search(r"\n  [a-z0-9-]+:\n", job[1:])
    job = job[:nxt.start() + 1] if nxt else job
    assert job.index("install -d -o 10001 -g 10001 -m 0770 /tmp/cp-rehearsal-shared") < job.index("helm/kind-action")
    assert job.index("deploy.sh rehearsal") < job.index("deploy.sh sandbox-check rehearsal")
    kind = yaml.safe_load((ROOT / "deploy/ci/kind.yaml").read_text())
    for node in kind["nodes"]:
        assert node["extraMounts"] == [{"hostPath": "/tmp/cp-rehearsal-shared", "containerPath": "/var/lib/cp-shared"}]


def test_prometheus_scrapes_the_workers():
    mon = (ROOT / "deploy/monitoring/k8s/monitoring.yaml").read_text()
    job = mon[mon.index("job_name: cp-sandbox"):mon.index("job_name: engine")]
    # The workers' own token (TM-SANDBOX-15), both kinds of worker.
    assert "credentials_file: /etc/prometheus/secrets/sandbox-metrics-token" in job
    assert "__meta_kubernetes_pod_label_app_kubernetes_io_component" in job and "regex: sandbox|sandbox-dbt" in job
    fn = _function("metrics_token_secret")
    assert "--from-file=sandbox-metrics-token=<(secret_field cp-control-plane-sandbox metrics-token" in fn
    assert "metrics_token_secret" in _function("monitoring") and "metrics_token_secret" in _function("rotate")


def test_the_check_script_runs_in_an_api_pod_and_says_how_it_went():
    src = (K8S / "sandbox_check.py").read_text()
    assert 'print("SANDBOX-CHECK "' in src and "sys.exit(code)" in src
    assert "CP_SANDBOX_TOKEN" not in src  # the token is read by control_plane.sandbox, never printed
    assert "A._run(path, \"query\"" in src and "A._run(path, \"import\"" in src and "A._run(path, \"read\"" in src


def test_a_prometheus_config_change_restarts_prometheus():
    """prometheus.yml is mounted with subPath, which never sees a ConfigMap update: a new scrape job
    or credentials file (the workers' own metrics token) reached Prometheus only when something else
    restarted it, and until then it scraped with the old settings (404 from every worker). The pod
    carries a checksum of the file, so a deploy that changes it restarts the pod."""
    mon = (ROOT / "deploy/monitoring/k8s/monitoring.yaml").read_text()
    docs = [d for d in yaml.safe_load_all(mon) if d]
    prom = next(d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "prometheus")
    ann = prom["spec"]["template"]["metadata"]["annotations"]
    assert ann.get("checksum/config") == "__PROMETHEUS_CHECKSUM__", ann
    body = _function("monitoring")
    assert 'prom_sum="$(python3' in body and "monitoring.yaml" in body.split("prom_sum=", 1)[1].split("\n", 1)[0]
    # Every placeholder in the manifest is filled in by the same sed.
    for placeholder in sorted(set(re.findall(r"__[A-Z_]+__", mon))):
        assert f"s#{placeholder}#" in body, placeholder
