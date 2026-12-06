"""deploy.sh with either region writing, and the planned switchover between them.

Runs the real script against fake `aws`, `kubectl` and `helm` that record every call and keep a
little state per cluster (the topology record, the engine's replica.primary, the control plane's
role). It checks what the script does and in what order; the real switchover runs in staging
(docs/runbooks/region-failover.md, "Planned round trip").
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy/aws/deploy.sh"

CONFIG = {
    "secret_name": "cp-staging", "image_repo": "control-plane",
    "regions": {
        slot: {"region": region, "cluster": f"cp-staging-{short}", "engine_bucket": f"engine-{short}",
               "engine_role": f"arn:aws:iam::1:role/engine-{short}", "kms_key_arn": "k", "efs_id": "fs"}
        for slot, region, short in (("primary", "us-east-1", "use1"), ("recovery", "us-east-2", "use2"))
    },
}
# Long, distinctive fake values: the tests check that none of them appears anywhere in a command's
# arguments, and a two-letter value ("mk") turned up inside random temp-file names now and then.
# Repeated words, so the secret scanner (gitleaks) sees no randomness in them.
SECRET = {"CP_ADMIN_TOKEN": "admin-admin-admin-admin", "CP_MASTER_KEY": "masterkey-masterkey-masterkey",
          "CP_METRICS_TOKEN": "metrics-metrics-metrics",
          "DIRECTORY_URL": "postgresql://dir", "PRIMARY_STORE_URL": "postgresql://store-use1",
          "RECOVERY_STORE_URL": "postgresql://store-use2", "RECOVERY_ADMIN_URL": "postgresql://admin-use2"}

# The operator image the fake cluster's instances run (deploy.sh's wait_cluster waits for it).
FAKE_OPERATOR = "ghcr.io/cloudnative-pg/cloudnative-pg:9.9.9@sha256:" + "0" * 64

FAKE_AWS = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
state = os.environ["FAKE_STATE"]
if a[:2] == ["ssm", "get-parameter"]:
    print(os.environ["FAKE_CONFIG"])
elif a[:2] == ["secretsmanager", "get-secret-value"]:
    print(os.environ["FAKE_SECRET"])
elif a[:2] == ["sts", "get-caller-identity"]:
    print("111122223333")
elif a[:2] == ["eks", "update-kubeconfig"]:
    alias = a[a.index("--alias") + 1]
    if alias in os.environ.get("FAKE_DOWN", "").split(","):
        sys.exit(1)
'''

FAKE_HELM = r'''#!/usr/bin/env python3
import json, os, sys
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({"ctx": open(os.environ["FAKE_STATE"] + "/current").read().strip()
                        if os.path.exists(os.environ["FAKE_STATE"] + "/current") else "",
                        "helm": sys.argv[1:]}) + "\n")
if sys.argv[1:2] == ["template"] and "templates/crds/crds.yaml" in sys.argv:  # cnpg_crds_check
    print("kind: CustomResourceDefinition")
if sys.argv[1:2] == ["pull"]:  # deploy.sh fetch_chart: write the chart where it was asked for
    a = sys.argv
    name, version, dest = a[2].split("/")[-1], a[a.index("--version") + 1], a[a.index("-d") + 1]
    os.makedirs(dest, exist_ok=True)
    open(f"{dest}/{name}-{version}.tgz", "w").write("chart")
if "upgrade" in sys.argv and any(x.startswith("region=") for x in sys.argv):  # the control plane's release
    ctx = open(os.environ["FAKE_STATE"] + "/current").read().strip()
    path = f"{os.environ['FAKE_STATE']}/{ctx}.json"
    st = json.load(open(path)) if os.path.exists(path) else {}
    st["role"] = "standby" if any(x.endswith("values-staging-standby.yaml") for x in sys.argv) else "writer"
    json.dump(st, open(path, "w"))
'''

FAKE_KUBECTL = r'''#!/usr/bin/env python3
import json, os, sys
S = os.environ["FAKE_STATE"]
CRD = {"metadata": {"name": "clusters.postgresql.cnpg.io"}, "spec": {"versions": [{"name": "v1", "served": True,
       "schema": {"openAPIV3Schema": {"properties": {"spec": {"properties": {"instances": {"type": "integer"}}}}}}}]}}
a = sys.argv[1:]
ctx = None
if "--context" in a:
    i = a.index("--context"); ctx = a[i + 1]; del a[i:i + 2]
if ctx is None:
    ctx = open(S + "/current").read().strip() if os.path.exists(S + "/current") else ""
a = [x for x in a if not x.startswith("--request-timeout")]
while "-n" in a:
    i = a.index("-n"); del a[i:i + 2]
path = f"{S}/{ctx}.json"
st = json.load(open(path)) if os.path.exists(path) else {}
stdin = "" if sys.stdin.isatty() else sys.stdin.read()
def save():
    json.dump(st, open(path, "w"))
def log(**kw):
    with open(os.environ["FAKE_LOG"], "a") as f:
        f.write(json.dumps({"ctx": ctx, "argv": a, **kw}) + "\n")
slot = ctx.rsplit("-", 1)[-1]
joined = " ".join(a)
if ctx and ctx in os.environ.get("FAKE_DOWN", "").split(",") and a[:2] != ["config", "use-context"]:
    sys.exit(1)
if a[:2] == ["config", "use-context"]:
    open(S + "/current", "w").write(a[2]); sys.exit(0)
if a[:1] == ["config"] and "current-context" in a:
    print(ctx); sys.exit(0)
files = {}
for i, x in enumerate(a):  # what kubectl would read from files (process substitutions)
    src = a[i + 1] if x == "--patch-file" and i + 1 < len(a) else (x.split("=", 2)[-1] if x.startswith("--from-file=") else None)
    if src and os.path.isfile(src) or (src and src.startswith("/dev/fd/")):
        files[x.split("=")[1] if x.startswith("--from-file=") else "patch"] = open(src).read()
log(stdin=stdin[:4000], files=files)
if "cp-topology" in joined and a[0] == "get":
    t = st.get("topology")
    print(f"{t['epoch']} {t['writer']}" if t else "", end="")
elif a[0] == "get" and "cp-switchover" in a:
    print("configmap/cp-switchover" if st.get("lock") else "", end="")
elif a[0] == "create" and "cp-switchover" in a:
    print("LOCK")
elif a[0] == "apply" and stdin.startswith("LOCK"):
    st["lock"] = True; save()
elif a[0] == "delete" and "cp-switchover" in a:
    st.pop("lock", None); save()
elif a[0] == "create" and "cp-topology" in a:
    env_file = next(x.split("=", 1)[1] for x in a if x.startswith("--from-env-file="))
    kv = dict(line.split("=", 1) for line in open(env_file).read().splitlines() if line)
    print("TOPOLOGY " + json.dumps(kv))
elif a[0] == "apply" and stdin.startswith("TOPOLOGY "):
    st["topology"] = json.loads(stdin.split(" ", 1)[1]); save()
elif a[0] == "apply" and "kind: Cluster" in stdin and "name: engine" in stdin:
    for line in stdin.splitlines():
        if line.strip().startswith("replica: {primary:"):
            st["engine_primary"] = line.split("primary:")[1].split(",")[0].strip(); save()
elif a[:3] == ["get", "deploy", "cp-control-plane-api"] and "image" in joined:
    print(st.get("image", "repo:" + os.environ["FAKE_TAG"]), end="")
elif a[:3] == ["get", "cluster", "engine"] and "spec.replica.primary" in joined:
    print(st.get("engine_primary", ""), end="")
elif a[:3] == ["get", "cluster", "engine"] and "demotionToken" in joined:
    print("demotion-token" if st.get("engine_primary", f"{slot}-engine") != f"{slot}-engine" else "", end="")
elif a[:3] == ["get", "cluster", "engine"] and "currentPrimary" in joined:
    print("engine-1", end="")
elif a[:2] == ["get", "cluster"] and "json" in a:  # wait_cluster: its instances
    print(json.dumps({"metadata": {"name": a[2], "namespace": "cp"}, "spec": {"instances": 3}}))
elif a[:2] == ["get", "pods"] and "json" in a and any("cnpg.io/podRole=instance" in x for x in a):
    pod = {"metadata": {}, "spec": {"initContainers": [{"name": "bootstrap-controller",
                                                        "image": os.environ["CNPG_OPERATOR_IMAGE"]}]},
           "status": {"conditions": [{"type": "Ready", "status": "True"}]}}
    print(json.dumps({"items": [pod] * 3}))
elif a[:2] == ["create", "--dry-run=client"] and any(x.endswith("crds.yaml") for x in a):  # cnpg_crds_check
    # Like the real kubectl: one indented JSON object per document of the file, back to back (no List).
    print(json.dumps(CRD, indent=4)); print(json.dumps(dict(CRD, metadata={"name": "poolers.postgresql.cnpg.io"}), indent=4))
elif a[:2] == ["get", "crd"]:
    print(json.dumps({"items": [CRD, dict(CRD, metadata={"name": "poolers.postgresql.cnpg.io"})]}))
elif a[:3] == ["get", "cluster", "engine"]:
    sys.exit(0 if st.get("engine_exists", True) else 1)
elif a[0] == "patch" and "cluster" in a and "replica" not in json.loads(a[a.index("-p") + 1])["spec"]:
    st["engine_rollout"] = json.loads(a[a.index("-p") + 1])["spec"]; save()  # engine_rollout
elif a[0] == "patch" and "cluster" in a:
    p = json.loads(a[a.index("-p") + 1])["spec"]["replica"]
    token = p["promotionToken"] if "promotionToken" in p else st.get("promotion_token")
    if token and p["primary"] != f"{slot}-engine":   # CloudNativePG's admission check
        print('The Cluster "engine" is invalid: spec.replicaCluster.token: Invalid value: "...": '
              "promotionToken is only allowed for primary clusters", file=sys.stderr)
        sys.exit(1)
    st["engine_primary"] = p["primary"]
    if token:
        st["promotion_token"] = token
    else:
        st.pop("promotion_token", None)
    save()
elif a[0] == "exec" and "psql" in a and "pg_is_in_recovery" in joined:
    print("t" if st.get("engine_primary") == f"{slot}-engine" else "f")
elif a[0] == "exec" and "healthz" in stdin:
    want = next(x.split("=", 1)[1] for x in a if x.startswith("WANT="))
    sys.exit(0 if st.get("role", "writer" if slot == "primary" else "standby") == want else 1)
elif a[0] == "exec" and "failover:promote" in stdin:
    st["role"] = "writer"; save()
    print("  us-east-1 is written by us-east-2 at epoch 2 (was us-east-1); 0 operations resume there")
elif a[0] == "get" and "secret" in a and "jsonpath" in joined:
    print("eA==", end="")
elif a[0] == "get" and "backup" in a:
    print("completed", end="")
elif a[0] == "get" and "job" in a:
    print("Complete", end="")
'''


@pytest.fixture
def fake(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name, body in (("aws", FAKE_AWS), ("kubectl", FAKE_KUBECTL), ("helm", FAKE_HELM)):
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
            return cur

        def run(self, *args, down="", tag="v1", check=True, input=None):
            env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_STATE": str(state),
                   "FAKE_LOG": str(logf), "FAKE_CONFIG": json.dumps(CONFIG), "FAKE_SECRET": json.dumps(SECRET),
                   "FAKE_TAG": tag, "FAKE_DOWN": down, "CP_YES": "1", "CHART_CACHE": str(state / "charts"),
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

        def reset_log(self):
            logf.write_text("")

    return Fake()


def _index(calls, pred, what):
    for i, c in enumerate(calls):
        if pred(c):
            return i
    raise AssertionError(f"no call: {what}")


def _kube(c, ctx, *words, stdin=None):
    return c.get("ctx") == f"cp-staging-{ctx}" and "argv" in c and all(w in " ".join(c["argv"]) for w in words) \
        and (stdin is None or stdin in c.get("stdin", ""))


def test_with_no_record_the_primary_region_writes(fake):
    r = fake.run("topology")
    assert "the primary region (us-east-1) writes" in r.stdout


def test_the_higher_epoch_wins_and_an_unresolvable_record_is_refused(fake):
    fake.cluster("primary", topology={"writer": "primary", "epoch": "1"})
    fake.cluster("recovery", topology={"writer": "recovery", "epoch": "2"})
    assert "the recovery region (us-east-2) writes" in fake.run("topology").stdout
    fake.cluster("recovery", topology={"writer": "recovery", "epoch": "1"})
    r = fake.run("topology", check=False)
    assert r.returncode != 0 and "disagree" in r.stderr


def test_a_deploy_refuses_when_it_cant_see_which_region_writes(fake):
    """An unreachable region might be the writer: deploying the other as the writer then would make two."""
    r = fake.run("primary", "--image", "v1", down="cp-staging-recovery", check=False)
    assert r.returncode != 0 and "can't reach the recovery region" in r.stderr
    # The tour and the console go by the reachable region's record, with a warning.
    r = fake.run("topology", down="cp-staging-recovery")
    assert "unreachable" in r.stderr and "primary region (us-east-1) writes" in r.stdout


def test_each_region_deploys_in_the_role_the_record_gives_it(fake):
    fake.cluster("primary", topology={"writer": "recovery", "epoch": "2"})
    fake.cluster("recovery", topology={"writer": "recovery", "epoch": "2"})
    fake.run("primary", "--image", "v1")
    calls = fake.calls()
    helm = next(c for c in calls if "helm" in c and "upgrade" in c["helm"] and "cp" in c["helm"]
                and any("control-plane" in x for x in c["helm"]))["helm"]
    assert any(x.endswith("values-staging-standby.yaml") for x in helm)  # us-east-1 is the standby now
    assert "config.CP_WRITER_REGION=us-east-2" in helm and "config.CP_RECOVERY_REGION=us-east-1" in helm
    engine = next(c for c in calls if c.get("argv", [])[:1] == ["apply"] and "kind: Cluster" in c.get("stdin", "")
                  and "name: engine" in c["stdin"])["stdin"]
    assert "replica: {primary: recovery-engine, source: recovery-engine, self: primary-engine}" in engine
    assert "s3://engine-use2/engine" in engine                       # it follows the writer's archive
    secret = next(c for c in calls if c.get("argv", [])[:3] == ["create", "secret", "generic"]
                  and "cp-secrets" in c["argv"])
    assert secret  # (its contents come from a file descriptor, never argv)
    assert not any(_kube(c, "primary", "seed-recovery") for c in calls)   # only the writer seeds
    assert any(_kube(c, "primary", "delete", "scheduledbackup", "engine-daily") for c in calls)
    assert any(_kube(c, "primary", "delete", "cronjob", "canary") for c in calls)
    assert not any(_kube(c, "primary", "apply", stdin="kind: CronJob") for c in calls)


def test_a_planned_switchover_stops_hands_over_and_rebuilds_in_order(fake):
    # The fail-back half covers a bug found in the staging exercise: the first switchover left a
    # promotion token on us-east-2's engine, and CloudNativePG refused to demote it ("promotionToken
    # is only allowed for primary clusters") until the demotion cleared it.
    for slot in ("primary", "recovery"):
        fake.cluster(slot, engine_primary="primary-engine")
    fake.run("switchover", "recovery", "--image", "v1")
    calls = fake.calls()
    at = {
        "canary off": _index(calls, lambda c: _kube(c, "primary", "delete", "cronjob", "canary"), "canary"),
        "controller stopped": _index(calls, lambda c: _kube(c, "primary", "scale", "controller", "--replicas=0"), "ctl"),
        "shipped": _index(calls, lambda c: _kube(c, "primary", "exec", "control_plane", "ship"), "ship"),
        "api stopped": _index(calls, lambda c: _kube(c, "primary", "scale", "deploy/cp-control-plane-api", "--replicas=0"), "api"),
        "demoted": _index(calls, lambda c: _kube(c, "primary", "patch", "cluster", "recovery-engine"), "demote"),
        "promoted engine": _index(calls, lambda c: _kube(c, "recovery", "patch", "promotionToken", "demotion-token"), "promote"),
        "own password": _index(calls, lambda c: _kube(c, "recovery", "exec", "psql", stdin="ALTER ROLE postgres"),
                               "the new writer's engine gets its own superuser password"),
        "promoted cp": _index(calls, lambda c: _kube(c, "recovery", "exec", stdin="failover:promote"), "cp promote"),
        "recorded": _index(calls, lambda c: _kube(c, "primary", "apply", stdin="TOPOLOGY"), "topology"),
        "reseeded": _index(calls, lambda c: _kube(c, "recovery", "run", "cp-seed", "--replace"), "seed"),
        "writer deployed": _index(calls, lambda c: "helm" in c and c["ctx"] == "cp-staging-recovery"
                                  and "upgrade" in c["helm"] and "region=us-east-1" in c["helm"], "writer"),
        "standby deployed": _index(calls, lambda c: "helm" in c and c["ctx"] == "cp-staging-primary"
                                   and "upgrade" in c["helm"] and "region=us-east-1" in c["helm"], "standby"),
        "tour": _index(calls, lambda c: _kube(c, "recovery", "apply", stdin="kind: Job"), "tour"),
    }
    order = list(at)
    assert sorted(order, key=at.get) == order, sorted(at.items(), key=lambda kv: kv[1])
    # The stale copy is replaced from the new writer's store: us-east-2's first, us-east-1's second.
    seed = calls[at["reseeded"]]["stdin"].split()
    assert seed[:2] == ["postgresql://store-use2", "postgresql://store-use1"]
    # Both clusters now say the recovery region writes, one epoch on.
    for slot in ("primary", "recovery"):
        assert fake.cluster(slot)["topology"] == {"writer": "recovery", "epoch": "1"}
    writer = calls[at["writer deployed"]]["helm"]
    assert not any(x.endswith("values-staging-standby.yaml") for x in writer)
    assert "config.CP_WRITER_REGION=us-east-2" in writer
    standby = calls[at["standby deployed"]]["helm"]
    assert any(x.endswith("values-staging-standby.yaml") for x in standby)
    assert any(_kube(c, "recovery", "apply", stdin="kind: ScheduledBackup") for c in calls)
    assert any(_kube(c, "recovery", "apply", stdin="kind: CronJob") for c in calls)    # the canary moved
    assert "the recovery region (us-east-2) writes" in fake.run("topology").stdout
    assert not fake.cluster("primary").get("lock") and not fake.cluster("recovery").get("lock")
    assert any(_kube(c, "primary", "apply", stdin="LOCK") for c in calls)

    # And back: a fail-back is the same switchover the other way.
    fake.reset_log()
    fake.run("failback", "--image", "v1")
    calls = fake.calls()
    seed = calls[_index(calls, lambda c: _kube(c, "primary", "run", "cp-seed", "--replace"), "seed")]["stdin"].split()
    assert seed[:2] == ["postgresql://store-use1", "postgresql://store-use2"]
    assert any(_kube(c, "primary", "patch", "promotionToken") for c in calls)
    assert fake.cluster("recovery")["topology"] == {"writer": "primary", "epoch": "2"}


def test_a_switchover_refuses_before_changing_anything(fake):
    """Mixed images, an engine not yet in the two-region topology, a standby that isn't one, or
    asking for the region that already writes: each stops before the old writer is touched."""
    def nothing_changed():
        return not any(c.get("argv", [""])[0] in ("scale", "patch", "delete", "run") for c in fake.calls())

    assert "already writes" in fake.run("switchover", "primary", "--image", "v1", check=False).stderr
    fake.cluster("primary", engine_primary="primary-engine")
    fake.cluster("recovery", engine_primary="primary-engine", image="repo:v0")
    r = fake.run("switchover", "recovery", "--image", "v1", check=False)
    assert r.returncode != 0 and "runs v0, not v1" in r.stderr and nothing_changed()
    fake.cluster("recovery", image="repo:v1", engine_primary="")
    r = fake.run("switchover", "recovery", "--image", "v1", check=False)
    assert r.returncode != 0 and "two-region topology" in r.stderr and nothing_changed()
    fake.cluster("recovery", engine_primary="primary-engine", role="writer")
    r = fake.run("switchover", "recovery", "--image", "v1", check=False)
    assert r.returncode != 0 and "healthy standby" in r.stderr and nothing_changed()


def test_an_emergency_failover_writes_without_the_lost_region(fake):
    """deploy.sh recovery --as-writer, with us-east-1 unreachable: the record moves to the recovery
    region, its engine is promoted, and its control plane doesn't replicate to the lost store."""
    fake.cluster("recovery", topology={"writer": "primary", "epoch": "1"})
    fake.run("recovery", "--image", "v1", "--as-writer", down="cp-staging-primary")
    assert fake.cluster("recovery")["topology"] == {"writer": "recovery", "epoch": "2"}
    assert fake.cluster("recovery")["engine_primary"] == "recovery-engine"
    calls = fake.calls()
    assert not any(_kube(c, "recovery", "seed-recovery") for c in calls)
    helm = next(c for c in calls if "helm" in c and "upgrade" in c["helm"] and "region=us-east-1" in c["helm"])["helm"]
    assert not any(x.endswith("values-staging-standby.yaml") for x in helm)


def test_the_kind_rehearsal_still_deploys_one_writer(fake):
    fake.run("rehearsal")
    calls = fake.calls()
    assert any(c.get("argv", [])[:1] == ["apply"] and "kind: CronJob" in c.get("stdin", "") for c in calls)
    assert not any("cp-topology" in " ".join(c.get("argv", [])) for c in calls)
    assert not any(c.get("argv", [])[:1] == ["apply"] and "kind: ScheduledBackup" in c.get("stdin", "") for c in calls)


def test_no_other_deploy_runs_while_a_switchover_is_part_way(fake):
    """The nightly staging workflow deploys both regions: mid-switchover that would deploy a region
    in the wrong role. A switchover that stopped part-way leaves the lock until someone finishes it."""
    fake.cluster("recovery", lock=True)
    r = fake.run("primary", "--image", "v1", check=False)
    assert r.returncode != 0 and "switchover is in progress" in r.stderr
    fake.run("switchover-unlock")
    fake.run("primary", "--image", "v1")


def test_prometheus_restarts_when_a_switchover_changes_the_regions_role():
    """Found in the staging failover exercise: after the switchover us-east-1's Prometheus still
    labelled its engine `primary`, because it reads its config only at start and nothing changed in
    its pod template. The new standby's normal archive lag fired EngineReplicationLag, and the new
    writer's engine was still labelled `replica`, hiding its real lag."""
    import re

    text = (ROOT / "deploy/monitoring/k8s/monitoring.yaml").read_text()
    deploy = text[text.index("metadata: {name: prometheus, namespace: cp-monitoring}"):]
    template = deploy[deploy.index("template:"):deploy.index("spec:", deploy.index("template:"))]
    assert re.search(r"annotations:.*__ENGINE_ROLE__", template), template


def test_the_writers_engine_always_has_its_own_superuser_password(fake):
    """Found in the staging round trip: after the fail-back, us-east-1's control plane couldn't log in
    to its engine ("password authentication failed for user postgres"). us-east-2's promotion had
    set the password to us-east-2's secret, and that replicated back. The switchover and every
    writer deploy now set the engine's password to the cluster's own secret, through stdin only."""
    fake.run("primary", "--image", "v1")
    calls = fake.calls()
    sets = [c for c in calls if _kube(c, "primary", "exec", "psql", stdin="ALTER ROLE postgres")]
    assert sets, "the writer's deploy sets its engine's superuser password"
    assert all("x" not in c["argv"] for c in sets)            # the password (fake: "x") is on stdin only
    assert "log_statement = 'none'" in sets[0]["stdin"]
    fake.reset_log()
    fake.cluster("primary", topology={"writer": "primary", "epoch": "1"})
    fake.cluster("recovery", topology={"writer": "primary", "epoch": "1"})
    fake.run("recovery", "--image", "v1")                     # the standby's engine is left alone
    assert not any(_kube(c, "recovery", "stdin", stdin="ALTER ROLE") or
                   ("ALTER ROLE" in c.get("stdin", "")) for c in fake.calls())


def test_retry_operation_retries_from_inside_the_api_pod_without_printing_the_token(fake):
    """Staging's two offboardings failed while the engine's password was wrong; once it was fixed,
    `deploy.sh retry-operation <id>` retries each under the same ID. It runs in an API pod with the
    operator token that pod already holds, so the token is never printed or put in argv."""
    fake.run("retry-operation", "op_cc171af3e147440f9ec5")
    calls = [c for c in fake.calls() if _kube(c, "primary", "exec", "deploy/cp-control-plane-api")]
    assert calls and "OP=op_cc171af3e147440f9ec5" in calls[-1]["argv"]
    assert ":retry" in calls[-1]["stdin"] and "CP_ADMIN_TOKEN" in calls[-1]["stdin"]
    assert not any(SECRET["CP_ADMIN_TOKEN"] in a for c in calls for a in c["argv"])   # the token's value is never in argv
    r = fake.run("retry-operation", "not-an-op", check=False)
    assert r.returncode != 0 and "usage" in r.stderr


def test_assistant_key_is_set_in_both_regions_without_ever_being_in_argv(fake):
    """Strata's AI assistant key: read from stdin (or the terminal, hidden), stored in its own
    secret in each region (deploys carry it into cp-secrets), and the API pods restart to load it."""
    key = "sk-ant-test-0123456789abcdef"
    fake.run("assistant-key", input=key + "\n")
    calls = fake.calls()
    for slot in ("primary", "recovery"):
        assert any(_kube(c, slot, "create", "secret") and "cp-assistant" in c["argv"] for c in calls), slot
        assert any(_kube(c, slot, "patch", "secret") and "cp-secrets" in c["argv"] for c in calls), slot
        assert any(_kube(c, slot, "rollout", "restart") for c in calls), slot
    assert not any(key in a for c in calls for a in c.get("argv", []))
    # Exactly the key: a trailing newline made an invalid Authorization header on staging.
    stored = [c["files"] for c in calls if c.get("files")]
    assert any(f.get("ANTHROPIC_API_KEY") == key for f in stored)
    import base64

    patches = [json.loads(f["patch"]) for f in stored if "patch" in f]
    assert patches and all(base64.b64decode(p["data"]["ANTHROPIC_API_KEY"]).decode() == key for p in patches)
    fake.reset_log()
    fake.run("assistant-key", input=" " + key + "\r\n")   # a paste with stray whitespace
    patches = [json.loads(c["files"]["patch"]) for c in fake.calls() if c.get("files", {}).get("patch")]
    assert all(base64.b64decode(p["data"]["ANTHROPIC_API_KEY"]).decode() == key for p in patches)
    r = fake.run("assistant-key", input="not-a-key\n", check=False)
    assert r.returncode != 0 and "doesn't look like an Anthropic API key" in r.stderr
