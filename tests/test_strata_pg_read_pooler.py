"""The Postgres endpoint's read-only string: a third PgBouncer Pooler of type ro (the region's
replicas), opt-in per deployment (deploy.sh CP_PG_READ_POOLER; docs/strata.md, "Read-only
connections"; TM-PGEP-9..11 in docs/threat-model.md).

Static: the Pooler and its Service (the same as the other two but for type ro), the switch's wiring
in deploy.sh, Terraform and the chart, the controller's patch list, the Connect dialog's strings,
the alert, the canary's probes and the docs.

With a real engine (CP_TEST_MERCURY_URL) and a streaming standby of it on the same host
(CP_TEST_PG_REPLICA_PORT): the read string reaches the standby, writes there are refused, another
project's database is refused, rotation and turning off end the login's sessions on the standby too,
read-only sessions count as activity, and the isolation canary's read-only probes. With PgBouncer
installed as well (`pgbouncer` on PATH), the same login through a local PgBouncer configured as
CloudNativePG configures the Pooler (auth_query, hba from the controller's rules, TLS required):
allow-listed login works, plaintext refused, writes refused, another database refused, an address
off the allow-list refused, the superuser refused."""
import dataclasses
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psycopg
import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from control_plane.config import Settings
from control_plane.models import Resource
from control_plane.strata.pipelines import endpoint as E
from control_plane.strata.pipelines import pooler as PO
from control_plane.strata.teradata.cloud import limits as td_limits
from tests.conftest import MERCURY_URL
from tests.test_strata import account, org, run

ROOT = Path(__file__).resolve().parents[1]
REPLICA_PORT = int(os.environ.get("CP_TEST_PG_REPLICA_PORT") or 0)
needs_replica = pytest.mark.skipif(not (MERCURY_URL and REPLICA_PORT),
                                   reason="needs a real engine and a streaming standby of it "
                                          "(CP_TEST_MERCURY_URL, CP_TEST_PG_REPLICA_PORT)")
needs_pgbouncer = pytest.mark.skipif(not (MERCURY_URL and REPLICA_PORT and shutil.which("pgbouncer")),
                                     reason="needs a real engine, a standby and PgBouncer")
READ_LABEL = "Read-only (replicas, same region)"


def _deploy_module():
    spec = importlib.util.spec_from_file_location("pg_endpoint_deploy", ROOT / "deploy/aws/pg_endpoint.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture(autouse=True)
def _limits():
    td_limits.hits.clear()
    E._replica_status.clear()
    yield
    td_limits.hits.clear()
    E._replica_status.clear()


# ---- the Pooler and its Service ----------------------------------------------------------------------

def test_the_read_pooler_is_off_by_default_and_the_other_two_never_change():
    m = _deploy_module()
    for mode in ("staging", "rehearsal"):
        off = m.manifests(mode, None, ["203.0.113.0/24"] if mode == "staging" else [])
        on = m.manifests(mode, None, ["203.0.113.0/24"] if mode == "staging" else [], read=True)
        names = lambda items: [i["metadata"]["name"] for i in items if i["kind"] == "Pooler"]  # noqa: E731
        assert names(off) == ["engine-pooler-tx", "engine-pooler-session"]
        assert names(on) == ["engine-pooler-tx", "engine-pooler-session", "engine-pooler-read"]
        # Turning it on adds one object and changes nothing else (the hostnames and strings stay).
        assert [i for i in on if i["metadata"]["name"] != "engine-pooler-read"] == off


def test_the_read_pooler_is_type_ro_and_otherwise_the_same_as_the_transaction_pooler():
    """Security parity (TM-PGEP-9): the same PgBouncer, auth_query and secret, parameters (TLS
    required), closed pg_hba, instances, labels, load balancer annotations and source ranges."""
    m = _deploy_module()
    items = {i["metadata"]["name"]: i for i in m.manifests("staging", None, ["203.0.113.0/24"], read=True)}
    tx, rd = items["engine-pooler-tx"]["spec"], items["engine-pooler-read"]["spec"]
    assert tx["type"] == "rw" and rd["type"] == "ro"
    assert rd["pgbouncer"]["poolMode"] == "transaction"
    assert {k: v for k, v in rd.items() if k != "type"} == {k: v for k, v in tx.items() if k != "type"}
    assert rd["pgbouncer"]["authQuery"] == "SELECT usename, passwd FROM _cp_pooler.lookup($1)"
    assert rd["pgbouncer"]["authQuerySecret"] == {"name": "engine-pooler-auth"}
    assert "client_tls_sslmode" not in rd["pgbouncer"]["parameters"]  # CloudNativePG's own; pg_hba refuses plaintext
    assert set(rd["pgbouncer"]["parameters"]) <= m.CNPG_ALLOWED_PARAMETERS
    assert rd["pgbouncer"]["pg_hba"] == PO.HEAD + PO.TAIL
    assert rd["instances"] == 2 and rd["template"] == tx["template"]  # sized and pinned as the other two
    assert rd["template"]["spec"]["containers"][0]["image"] == m.PGBOUNCER_IMAGE
    assert rd["template"]["metadata"]["labels"] == {"strata.dev/pg-endpoint": "true"}
    svc = rd["serviceTemplate"]
    assert svc["spec"] == {"type": "LoadBalancer", "loadBalancerSourceRanges": ["203.0.113.0/24"]}
    assert svc["metadata"]["annotations"]["service.beta.kubernetes.io/aws-load-balancer-target-group-attributes"] \
        == "preserve_client_ip.enabled=true"
    # The engine-pooler NetworkPolicy selects it by the same label.
    (np,) = [i for i in items.values() if i["kind"] == "NetworkPolicy"]
    assert np["spec"]["podSelector"] == {"matchLabels": {"strata.dev/pg-endpoint": "true"}}
    # A redeploy keeps the rules the controller wrote into it.
    kept = {"engine-pooler-read": ["hostssl b_x o_y_direct 8.8.8.0/24 scram-sha-256"]}
    again = {i["metadata"]["name"]: i for i in m.manifests("staging", kept, [], read=True)}
    assert again["engine-pooler-read"]["spec"]["pgbouncer"]["pg_hba"] == kept["engine-pooler-read"]
    assert again["engine-pooler-tx"]["spec"]["pgbouncer"]["pg_hba"] == PO.HEAD + PO.TAIL


DIGEST_PINNED = re.compile(r"^[a-z0-9][a-z0-9./_-]*(:[A-Za-z0-9._-]+)?@sha256:[a-f0-9]{64}$")


@pytest.mark.parametrize("mode", ["staging", "rehearsal"])
def test_every_pooler_pod_passes_the_cluster_policies(mode):
    """The cp namespace's admission policies (digest-pinned third-party images, CPU and memory
    requests on every container, runAsNonRoot, no privilege escalation, drop ALL, read-only root,
    no host namespaces or hostPath), for all three Poolers' pod templates. CloudNativePG sets the
    same security contexts itself (it overwrites them) and keeps the image and resources given here;
    the init container's image is the operator's, filled in by the operator."""
    m = _deploy_module()
    poolers = [i for i in m.manifests(mode, None, [], read=True) if i["kind"] == "Pooler"]
    assert [p["metadata"]["name"] for p in poolers] == ["engine-pooler-tx", "engine-pooler-session", "engine-pooler-read"]
    for p in poolers:
        name, pod = p["metadata"]["name"], p["spec"]["template"]["spec"]
        assert pod["securityContext"]["runAsNonRoot"] is True, name
        for key in ("hostNetwork", "hostPID", "hostIPC", "volumes"):  # CNPG adds secrets and an emptyDir only
            assert not pod.get(key), (name, key)
        (main,) = pod["containers"]
        (init,) = pod["initContainers"]
        assert main["name"] == "pgbouncer" and init["name"] == "bootstrap-controller"
        assert DIGEST_PINNED.match(main["image"]), main["image"]
        assert ":latest" not in main["image"]
        assert "image" not in init  # the operator's image (overwritten by CNPG regardless)
        for c in (main, init):
            req = c["resources"]["requests"]
            assert req.get("cpu") and req.get("memory"), (name, c["name"])
            assert c["resources"]["limits"].get("memory"), (name, c["name"])
            sc = c["securityContext"]
            assert sc["runAsNonRoot"] is True and sc["allowPrivilegeEscalation"] is False, (name, c["name"])
            assert sc["capabilities"]["drop"] == ["ALL"] and not sc["capabilities"].get("add"), (name, c["name"])
            assert sc["readOnlyRootFilesystem"] is True and sc.get("privileged") is False, (name, c["name"])
            assert not c.get("volumeMounts") and not c.get("ports"), (name, c["name"])
    # One pin for all three, and it is the operator's own PgBouncer version.
    assert len({p["spec"]["template"]["spec"]["containers"][0]["image"] for p in poolers}) == 1
    assert m.PGBOUNCER_IMAGE.startswith("ghcr.io/cloudnative-pg/pgbouncer:1.23.0@sha256:")


def test_the_engine_policy_admits_the_read_poolers_pods_by_their_pooler_label():
    """CloudNativePG labels every Pooler's pods cnpg.io/poolerName=<name>: the engine's policy admits
    that label (any pooler), and excludes pooler pods from the instances it protects."""
    policy = yaml.safe_load((ROOT / "deploy/aws/k8s/engine-netpol.yaml").read_text())
    peers = policy["spec"]["ingress"][0]["from"]
    assert {"podSelector": {"matchExpressions": [{"key": "cnpg.io/poolerName", "operator": "Exists"}]}} in peers
    assert {"key": "cnpg.io/poolerName", "operator": "DoesNotExist"} in policy["spec"]["podSelector"]["matchExpressions"]


def test_the_cli_lists_the_poolers_the_controller_patches():
    script = str(ROOT / "deploy/aws/pg_endpoint.py")
    out = lambda *a: subprocess.run(["python3", script, *a], capture_output=True, text=True)  # noqa: E731
    assert out("poolers", "off").stdout.strip() == "engine-pooler-tx,engine-pooler-session"
    assert out("poolers", "on").stdout.strip() == "engine-pooler-tx,engine-pooler-session,engine-pooler-read"
    assert out("poolers", "yes").returncode != 0
    items = json.loads(out("manifests", "rehearsal", "-", "", "on").stdout)["items"]
    assert [i["spec"].get("type") for i in items if i["kind"] == "Pooler"] == ["rw", "rw", "ro"]
    items = json.loads(out("manifests", "rehearsal", "-", "").stdout)["items"]
    assert [i["spec"].get("type") for i in items if i["kind"] == "Pooler"] == ["rw", "rw"]


# ---- the switch: deploy.sh, Terraform, the chart -----------------------------------------------------------

def _fn(sh: str, name: str) -> str:
    start = sh.index(f"\n{name}() {{") + 1
    return sh[start:sh.index("\n}\n", start) + 3]


@pytest.mark.parametrize("mode,endpoint,env,cfg,want", [
    ("rehearsal", True, "", None, "on"),          # the rehearsal runs it
    ("rehearsal", False, "on", None, "off"),      # never without the endpoint
    ("rehearsal", True, "off", None, "off"),
    ("primary", True, "", None, "off"),           # staging: off by default
    ("primary", True, "", True, "on"),            # Terraform's enable_pg_read_pooler
    ("primary", True, "off", True, "off"),        # CP_PG_READ_POOLER decides when set
    ("primary", True, "on", None, "on"),
    ("primary", False, "on", True, "off"),        # the endpoint off: the read pooler off too
])
def test_the_switch(mode, endpoint, env, cfg, want, tmp_path):
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    conf = tmp_path / "cfg.json"
    conf.write_text(json.dumps({"pg_endpoint": {"enabled": endpoint, "read_pooler": cfg}}))
    script = "\n".join([
        "set -euo pipefail", "die() { printf 'error: %s\\n' \"$*\" >&2; exit 1; }",
        'cfg() { python3 -c "import json,sys; c=json.load(open(sys.argv[1])); print($1)" "$CFG_FILE"; }',
        _fn(sh, "pg_endpoint_on"), _fn(sh, "pg_read_pooler"), f'pg_read_pooler "{mode}"'])
    env_vars = {**os.environ, "CFG_FILE": str(conf), "PG_ENDPOINT": "1" if endpoint else "0", "CP_PG_READ_POOLER": env}
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env_vars)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == want
    bad = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                         env={**env_vars, "CP_PG_READ_POOLER": "yes", "PG_ENDPOINT": "1"})
    if endpoint:
        assert bad.returncode != 0 and "on or off" in bad.stderr


def test_deploy_wires_the_read_pooler_into_the_poolers_the_controller_and_the_chart():
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    pe = _fn(sh, "pg_endpoint")
    # Off with the endpoint: all three go (their load balancers with them); read off alone: only it.
    assert "engine-pooler-tx engine-pooler-session engine-pooler-read --ignore-not-found" in pe
    assert 'if [ "$read" = off ] && kubectl get pooler -n "$NS" engine-pooler-read' in pe
    assert 'kubectl delete pooler -n "$NS" engine-pooler-read --ignore-not-found' in pe
    # The allow-lists the controller wrote are kept across deploys, the read pooler's too.
    assert '("engine-pooler-tx", "engine-pooler-session", "engine-pooler-read")' in pe
    assert 'manifests "$kind" "$dir/hba.json" "$cidrs" "$read"' in pe
    cp = _fn(sh, "control_plane")
    assert 'names="$(python3 "$HERE/pg_endpoint.py" poolers "$read")"' in cp
    assert '--set-string "config.CP_PG_ENDPOINT_POOLERS=${names//,/\\\\,}" --set "pgEndpoint.poolers={$names}"' in cp
    assert 'rd_host="engine-pooler-read.$NS.svc"' in cp and "config.CP_PG_ENDPOINT_READ_HOST=$rd_host" in cp
    # The existing two strings' settings are untouched.
    assert '--set-string "config.CP_PG_ENDPOINT_HOST=$tx_host" --set-string "config.CP_PG_ENDPOINT_SESSION_HOST=$se_host"' in cp
    assert "--from-literal" not in sh
    # shutdown.sh deletes every Pooler (and so the read pooler's load balancer).
    assert "kubectl delete pooler.postgresql.cnpg.io -n \"$NS\" --all" in (ROOT / "deploy/aws/shutdown.sh").read_text()
    tf = (ROOT / "deploy/aws/terraform/staging/pg_endpoint.tf").read_text()
    var = tf[tf.index('variable "enable_pg_read_pooler"'):]
    assert "default     = false" in var[:var.index("}")]
    assert "read_pooler  = var.enable_pg_endpoint && var.enable_pg_read_pooler" in tf
    values = yaml.safe_load((ROOT / "deploy/helm/control-plane/values.yaml").read_text())
    assert values["pgEndpoint"] == {"enabled": False, "poolers": ["engine-pooler-tx", "engine-pooler-session"]}


def _check_module():
    spec = importlib.util.spec_from_file_location("pg_read_check", ROOT / "deploy/aws/pg_read_check.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_the_rehearsal_runs_the_read_pooler_and_checks_it_end_to_end():
    """CI's kind rehearsal deploys with the endpoint (so the read pooler is on there) and then runs
    deploy.sh pg-read-check: what only a cluster can prove (README, "Read pooler")."""
    wf = yaml.safe_load((ROOT / ".github/workflows/test.yml").read_text())
    steps = wf["jobs"]["staging-rehearsal"]["steps"]
    deploy = next(i for i, s in enumerate(steps) if s.get("run") == "bash deploy/aws/deploy.sh rehearsal")
    assert steps[deploy]["env"]["PG_ENDPOINT"] == "1"
    check = next(i for i, s in enumerate(steps) if s.get("run") == "bash deploy/aws/deploy.sh pg-read-check rehearsal")
    assert check > deploy
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    assert re.search(r"^  pg-read-check\) pg_read_check_cmd", sh, re.M)
    assert 'python3 "$HERE/pg_read_check.py" "$NS"' in _fn(sh, "pg_read_check_cmd")
    assert "deploy/aws/pg_read_check.py" in (ROOT / ".github/workflows/test.yml").read_text()


def test_the_cluster_check_compares_the_read_pooler_with_the_transaction_pooler():
    m, c = _deploy_module(), _check_module()
    items = {i["metadata"]["name"]: i for i in m.manifests("staging", None, [], read=True)}
    assert c.same_as_tx(items["engine-pooler-read"], items["engine-pooler-tx"]) == []
    bad = json.loads(json.dumps(items["engine-pooler-read"]))
    bad["spec"]["type"] = "r"
    bad["spec"]["pgbouncer"]["authQuery"] = "SELECT usename, passwd FROM pg_shadow WHERE usename=$1"
    bad["spec"]["pgbouncer"]["pg_hba"] = [r for r in bad["spec"]["pgbouncer"]["pg_hba"] if not r.startswith("hostnossl")]
    problems = c.same_as_tx(bad, items["engine-pooler-tx"])
    assert any("type" in p for p in problems) and any("authQuery" in p for p in problems)
    assert any("TLS" in p for p in problems)
    # Its temporary rule goes where the controller puts projects' rules: after the TLS rejects,
    # before the final rejects.
    rule = "hostssl zz_read_check zz_read_check 10.244.1.7/32 scram-sha-256"
    assert c.with_rule(PO.rules([]), rule) == PO.HEAD + [rule] + PO.TAIL
    assert c.with_rule(c.with_rule(PO.rules([]), rule), rule) == PO.HEAD + [rule] + PO.TAIL
    pw = "zz-read-check-" + os.urandom(12).hex()  # long: a short one can turn up in base64 by chance
    v = c.scram_verifier(pw)
    assert v.startswith("SCRAM-SHA-256$4096:") and pw not in v and len(v.split("$")[2].split(":")) == 2
    src = (ROOT / "deploy/aws/pg_read_check.py").read_text()
    assert "PGPASSWORD=" not in src.replace("read -r PGPASSWORD", "") and "stdin=password" in src


def test_the_chart_role_names_the_read_pooler_only_when_given(tmp_path):
    helm = shutil.which("helm")
    if not helm:
        pytest.skip("helm not installed (CI renders the chart)")
    chart = ROOT / "deploy/helm/control-plane"
    base = [helm, "template", "cp", str(chart), "--set-string", "secrets.values.CP_MASTER_KEY=x",
            "--set", "pgEndpoint.enabled=true"]
    on = subprocess.run(base + ["--set", "pgEndpoint.poolers={engine-pooler-tx,engine-pooler-session,engine-pooler-read}"],
                        capture_output=True, text=True, check=True).stdout
    off = subprocess.run(base, capture_output=True, text=True, check=True).stdout
    role = lambda text: next(d for d in yaml.safe_load_all(text) if d and d["kind"] == "Role"  # noqa: E731
                             and d["metadata"]["name"].endswith("-pg-endpoint"))
    assert role(on)["rules"][0]["resourceNames"] == ["engine-pooler-tx", "engine-pooler-session", "engine-pooler-read"]
    assert role(off)["rules"][0]["resourceNames"] == ["engine-pooler-tx", "engine-pooler-session"]
    assert role(on)["rules"][0]["verbs"] == ["get", "patch"]


# ---- the controller ------------------------------------------------------------------------------------

def test_the_settings_and_the_controller_patch_every_pooler_listed_with_the_same_rules(tmp_path, settings):
    assert Settings().pg_endpoint_read_host == "" and Settings().pg_endpoint_poolers == (
        "engine-pooler-tx", "engine-pooler-session")
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_PATCH(self):
            n = int(self.headers.get("content-length") or 0)
            seen.append((self.path, json.loads(self.rfile.read(n))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (tmp_path / "token").write_text("sa-token\n")
    lines = PO.rules([("b_db1", ["o_a_direct"], ["8.8.8.0/24"])])
    try:
        st = dataclasses.replace(settings, pg_endpoint_mode="pooler", pg_endpoint_namespace="cp",
                                 pg_endpoint_poolers=("engine-pooler-tx", "engine-pooler-session", "engine-pooler-read"))
        PO.KubernetesSink(st, base=f"http://127.0.0.1:{srv.server_port}", token_dir=str(tmp_path)).apply(lines)
    finally:
        srv.shutdown()
    assert [p.rsplit("/", 1)[1] for p, _ in seen] == ["engine-pooler-tx", "engine-pooler-session", "engine-pooler-read"]
    assert all(body == {"spec": {"pgbouncer": {"pg_hba": lines}}} for _, body in seen)


def test_settings_from_the_environment(monkeypatch):
    monkeypatch.setenv("CP_PG_ENDPOINT_POOLERS", "engine-pooler-tx,engine-pooler-session,engine-pooler-read")
    monkeypatch.setenv("CP_PG_ENDPOINT_READ_HOST", " ro.example.net ")
    monkeypatch.setenv("CP_PG_ENDPOINT_READ_PORT", "6432")
    s = Settings.from_env()
    assert s.pg_endpoint_poolers == ("engine-pooler-tx", "engine-pooler-session", "engine-pooler-read")
    assert (s.pg_endpoint_read_host, s.pg_endpoint_read_port) == ("ro.example.net", 6432)


# ---- what customers see ------------------------------------------------------------------------------------

class _FakeBackend:
    public_host, public_port, sslmode, port = "engine.example.net", 5432, "require", 5432

    def __init__(self, rows=()):
        self.rows = list(rows)

    def _run(self, sql, params=None, dbname=None, fetch=False):
        assert "pg_stat_replication" in sql
        return self.rows


def _row():
    return types.SimpleNamespace(enabled=True, cidrs=[], presets=[], status="on", status_detail=None, conn_limit=10,
                                 reveal_ref=None, password_set_at=None, revealed_at=None, login_role="o_x_direct",
                                 database="b_x")


def test_the_read_string_is_only_added_and_carries_the_replicas_lag(settings):
    s = dataclasses.replace(settings, pg_endpoint_mode="pooler", pg_endpoint_host="tx.example.net",
                            pg_endpoint_session_host="se.example.net")
    without = E.view(s, _FakeBackend(), _row(), None)["connection"]
    assert "read" not in without
    s2 = dataclasses.replace(s, pg_endpoint_read_host="ro.example.net")
    with_read = E.view(s2, _FakeBackend([("10.0.1.7", "streaming", 0.25, 1024.0), ("10.0.2.9", "streaming", None, 0.0),
                                         ("10.0.3.1", "catchup", 30.0, 1e9)]), _row(), None)["connection"]
    # The transaction and session strings are exactly what they were.
    assert {k: v for k, v in with_read.items() if k != "read"} == without
    rd = with_read["read"]
    assert rd["host"] == "ro.example.net" and rd["port"] == 5432 and rd["read_only"] is True
    assert rd["uri"] == "postgresql://o_x_direct:[YOUR-PASSWORD]@ro.example.net:5432/b_x?sslmode=require"
    assert rd["replicas"] == 2 and rd["lag_s"] == 0.25  # streaming ones only; NULL lag caught up = 0
    assert "eventually consistent" in rd["note"].lower() or "Eventually consistent" in rd["note"]
    E._replica_status.clear()
    none = E.view(s2, _FakeBackend([]), _row(), None)["connection"]["read"]
    assert none["replicas"] == 0 and none["lag_s"] is None

    class Broken(_FakeBackend):
        def _run(self, *a, **k):
            raise RuntimeError("down")

    E._replica_status.clear()
    unknown = E.view(s2, Broken(), _row(), None)["connection"]["read"]
    assert unknown["replicas"] is None and unknown["uri"]  # the string is still shown


def test_the_connect_dialog_offers_the_read_string_as_a_third_choice():
    js = (ROOT / "control_plane/strata/static/app.js").read_text()
    body = js[js.index("async function connectDialog("):js.index("function allowListEditor(")]
    assert f"'{READ_LABEL}'" in body and "if (c.read) modes.push(['read'" in body
    assert "['transaction', 'Transaction pooler'], ['session', 'Session pooler']" in body  # unchanged
    assert "Eventually consistent" in body and "typically less than a second behind" in body
    assert "Writes are refused" in body and "cannot execute INSERT in a read-only transaction" in body
    assert "No healthy replica" in body
    routes = (ROOT / "control_plane/strata/pipelines/routes.py").read_text()
    assert 'for mode in ("transaction", "session", "read")' in routes


# ---- the alert, the canary, the docs ------------------------------------------------------------------------

def test_replica_lag_alerts_only_where_the_read_pooler_runs():
    rules = {r["alert"]: r for g in yaml.safe_load((ROOT / "deploy/monitoring/rules/engine.yaml").read_text())["groups"]
             for r in g["rules"]}
    r = rules["EngineReadReplicaLag"]
    assert "> 10" in r["expr"] and 'engine-pooler-read-.+' in r["expr"] and r["for"] == "5m"
    assert r["annotations"]["runbook_url"].endswith("/docs/runbooks/pg-read-replicas.md")
    sc = yaml.safe_load((ROOT / "deploy/monitoring/tests/scenarios.yaml").read_text())
    assert any("EngineReadReplicaLag" in (s.get("fires") or {}) for s in sc)
    assert sum("EngineReadReplicaLag" in (s.get("quiet") or {}) for s in sc) >= 3


def test_the_canary_probes_the_read_string_only_where_it_is_set_up():
    from control_plane import isolation_canary as IC

    calls = []

    class Api:
        def __init__(self, view):
            self.view = view

        def get(self, path, **kw):
            calls.append(("GET", path))
            return IC.Resp(200, json.dumps(self.view))

        def post(self, path, **kw):
            calls.append(("POST", path))
            return IC.Resp(500)

        def req(self, method, path, **kw):
            calls.append((method, path))
            return IC.Resp(500)

    t = {"pg_login": {"user": "u", "password": "p"}}
    IC._setup_pg_read(Api({"available": False}), "a", t, {}, "prj_x", lambda s: None)
    assert "pg_login" not in t and calls == [("GET", "/strata/v1/projects/prj_x/pg-endpoint")]
    logs: list[str] = []
    t = {"pg_login": {"user": "u", "password": "p"}}
    os.environ.pop(IC.PG_CIDRS_ENV, None)
    IC._setup_pg_read(Api({"available": True, "mode": "pooler"}), "a", t, {}, "prj_x", logs.append)
    assert "pg_login" not in t and IC.PG_CIDRS_ENV in logs[0] and "p" not in logs[0].split(":")[-1].split()
    # A side with no read string has no such probe and no such control.
    side = IC.Side("a", {"project_id": "p", "tenant_id": "t", "marker": "m"})
    other = IC.Side("b", {"project_id": "q", "tenant_id": "u", "marker": "n"})
    other.ids["database"] = "b_q"
    assert not [n for n, *_ in IC.probes(Api({}), side, other, True) if n.startswith("pg_read.")]
    assert not [n for n, *_ in IC.same_tenant_probes(Api({}), side, True) if n.startswith("pg_read.")]
    side.pg_read = {"host": "127.0.0.1", "port": 1, "sslmode": "require", "database": "b_p"}
    assert [n for n, *_ in IC.probes(Api({}), side, other, True) if n.startswith("pg_read.")] == ["pg_read.other_database"]
    assert [n for n, *_ in IC.same_tenant_probes(Api({}), side, True) if n.startswith("pg_read.")] == \
        ["pg_read.write_refused"]
    # Judging: a refused sign-in is refused; nothing answering is inconclusive; getting in at all (even
    # if the statement then fails) is a breach.
    assert IC._pg_refused(("denied", "refused at sign-in"), ["n"], "x")[0] == "refused"
    assert IC._pg_refused(("unreachable", "OperationalError"), ["n"], "x")[0] == "inconclusive"
    assert IC._pg_refused(("ok", [["n"]]), ["n"], "x") == ("breach", "B's marker through the read-only string (x)")
    assert IC._pg_refused(("ok", []), ["n"], "x")[0] == "breach"
    assert IC._pg_refused(("error", "42501"), ["n"], "x")[0] == "breach"
    # A write must fail as a standby fails it (25006); anything else says nothing.
    assert IC._pg_read_only(("error", "25006"))[0] == "refused"
    assert IC._pg_read_only(("ok", []))[0] == "breach"
    assert IC._pg_read_only(("error", "42501"))[0] == "inconclusive"
    assert IC._pg_read_only(("denied", "x"))[0] == "inconclusive"
    # Port 1 on localhost: nothing answers, which is never "refused".
    assert IC._pg(side, "b_p", "select 1")[0] == "unreachable"


def test_the_docs_cover_the_read_string():
    strata = (ROOT / "docs/strata.md").read_text()
    sec = strata[strata.index("### Read-only connections"):]
    sec = sec[:sec.index("\n## ")]
    for s in (READ_LABEL, "cannot execute INSERT in a read-only transaction", "25006", "eventually consistent",
              "no healthy replica", "never"):
        assert s.lower() in sec.lower(), s
    tm = (ROOT / "docs/threat-model.md").read_text()
    for row in ("TM-PGEP-9", "TM-PGEP-10", "TM-PGEP-11"):
        assert f"| {row} |" in tm, row
    readme = (ROOT / "deploy/aws/README.md").read_text()
    for s in ("CP_PG_READ_POOLER", "enable_pg_read_pooler", "engine-pooler-read", "pg_is_in_recovery"):
        assert s in readme, s
    assert (ROOT / "docs/runbooks/pg-read-replicas.md").exists()


# ---- on a real engine with a standby ------------------------------------------------------------------------

def _admin(query, params=None, port=None, dbname=None):
    from urllib.parse import urlparse

    u = urlparse(MERCURY_URL)
    with psycopg.connect(host=u.hostname, port=port or u.port, user=u.username, password=u.password,
                         dbname=dbname or (u.path.lstrip("/") or "postgres"), autocommit=True) as c:
        cur = c.execute(query, params)
        return cur.fetchall() if cur.description else None


def _replayed(timeout=10.0):
    """Wait until the standby has replayed everything the primary has written so far."""
    (lsn,), = _admin("SELECT pg_current_wal_lsn()::text")
    deadline = time.monotonic() + timeout
    while not _admin("SELECT pg_last_wal_replay_lsn() >= %s::pg_lsn", (lsn,), port=REPLICA_PORT)[0][0]:
        assert time.monotonic() < deadline, "the standby didn't catch up"
        time.sleep(0.05)


@pytest.fixture
def rapp(settings, monkeypatch):
    monkeypatch.setenv("CP_PG_ENDPOINT_REPLICA_PORT", str(REPLICA_PORT))
    return create_app(dataclasses.replace(settings, strata_show_links=True, pg_endpoint_mode="direct",
                                          pg_endpoint_read_host="127.0.0.1", pg_endpoint_read_port=REPLICA_PORT))


@pytest.fixture
def rc(rapp):
    with TestClient(rapp) as c:
        yield c


def _project(c, app, h, t, name):
    r = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": name}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"]
    run(app)
    return pid


def _ep(pid, rest=""):
    return f"/strata/v1/projects/{pid}/pg-endpoint{rest}"


def _on(c, h, pid):
    st = c.post(_ep(pid, ":enable"), headers=h)
    assert st.status_code == 200, st.text
    pw = c.post(_ep(pid, "/password:reveal"), headers=h).json()
    return st.json()["connection"], pw


def _read(info, password, database=None, **kw):
    return psycopg.connect(host=info["read"]["host"], port=info["read"]["port"], dbname=database or info["database"],
                           user=info["user"], password=password, connect_timeout=5, **kw)


def _sql(c, h, pid, query):
    api = c.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    base = "/" + api["url"].split("://", 1)[1].split("/", 1)[1]
    r = c.post(f"{base}/pg/v1/query", json={"query": query}, headers={"apikey": api["service_role_key"]})
    assert r.status_code == 200, r.text


@needs_replica
def test_the_read_string_reads_from_the_standby_and_writes_fail_cleanly(rc, rapp):
    s = account(rc)
    _, t, h = org(rc, s)
    run(rapp, 5)
    pid = _project(rc, rapp, h, t, "shop")
    info, rv = _on(rc, h, pid)
    pw = rv["password"]
    assert rv["read_uri"].startswith(f"postgresql://{info['user']}:") and f":{REPLICA_PORT}/" in rv["read_uri"]
    assert rv["transaction_uri"] != rv["read_uri"] and f":{REPLICA_PORT}/" not in rv["transaction_uri"]
    _sql(rc, h, pid, "create table items (id bigint primary key, title text); insert into items values (1, 'a')")
    _replayed()
    with _read(info, pw) as c:
        assert c.execute("select pg_is_in_recovery(), current_user, session_user").fetchone()[0] is True
        assert c.execute("select title from items where id = 1").fetchone() == ("a",)
        # Every kind of write fails the same way: SQLSTATE 25006, "read-only transaction".
        for stmt in ("insert into items values (2, 'b')", "update items set title = 'x'", "delete from items",
                     "create table made_here (x int)", "create temporary table t (x int)",
                     "select * from items for update"):
            with pytest.raises(psycopg.errors.ReadOnlySqlTransaction) as e:
                c.execute(stmt)
            assert e.value.sqlstate == "25006" and "read-only transaction" in str(e.value), stmt
            c.rollback()
        with pytest.raises(psycopg.Error) as e:
            c.execute("set transaction read write")
        assert "recovery" in str(e.value)
        c.rollback()
    # Nothing was written; the transaction string still writes, on the primary.
    with psycopg.connect(host=info["transaction"]["host"], port=info["transaction"]["port"], dbname=info["database"],
                         user=info["user"], password=pw) as c:
        assert c.execute("select pg_is_in_recovery(), count(*) from items").fetchone() == (False, 1)
    # The page shows the standby and its lag.
    st = rc.get(_ep(pid), headers=h).json()["connection"]["read"]
    assert st["replicas"] == 1 and st["lag_s"] is not None and st["lag_s"] < 5


@needs_replica
def test_another_projects_database_is_refused_on_the_read_string(rc, rapp):
    s = account(rc)
    _, t, h = org(rc, s)
    run(rapp, 5)
    a_info, a = _on(rc, h, _project(rc, rapp, h, t, "a"))
    b_info, _ = _on(rc, h, _project(rc, rapp, h, t, "b"))
    _replayed()
    with pytest.raises(psycopg.OperationalError) as e:
        _read(a_info, a["password"], database=b_info["database"]).close()
    assert "permission denied for database" in str(e.value)
    with pytest.raises(psycopg.OperationalError):
        _read(a_info, a["password"], database="postgres").close()


@needs_replica
def test_rotate_and_off_end_the_logins_sessions_on_the_standby_too(rc, rapp):
    """TM-PGEP-10: a rotated password (or a removed login) is in force on the standby before the
    login's sessions there end, so the read string's sessions don't outlive it."""
    s = account(rc)
    _, t, h = org(rc, s)
    run(rapp, 5)
    pid = _project(rc, rapp, h, t, "shop")
    info, rv = _on(rc, h, pid)
    _replayed()
    held = _read(info, rv["password"], autocommit=True)
    held.execute("select 1")
    assert rc.post(_ep(pid, ":rotate"), headers=h).status_code == 200
    with pytest.raises(psycopg.OperationalError):
        held.execute("select 1")
    held.close()
    with pytest.raises(psycopg.OperationalError):
        _read(info, rv["password"]).close()  # the old password, at once: already refused there
    pw2 = rc.post(_ep(pid, "/password:reveal"), headers=h).json()["password"]
    held = _read(info, pw2, autocommit=True)
    held.execute("select 1")
    assert rc.post(_ep(pid, ":disable"), headers=h).status_code == 200
    with pytest.raises(psycopg.OperationalError):
        held.execute("select 1")
    held.close()
    assert not _admin("select 1 from pg_roles where rolname = %s", (info["user"],), port=REPLICA_PORT)


@needs_replica
def test_read_only_sessions_count_as_activity(rc, rapp):
    s = account(rc)
    _, t, h = org(rc, s)
    run(rapp, 5)
    pid = _project(rc, rapp, h, t, "shop")
    info, rv = _on(rc, h, pid)
    platform = rapp.state.platform
    backend = platform.registry.get("mercury").backend
    _replayed()
    with platform.sessions() as db:
        ep = db.scalars(select(Resource).where(Resource.project_id == pid, Resource.name == "main-rw")).one()
        before = ep.last_activity_at
    clock.advance(5)
    with _read(info, rv["password"]):
        PO.sample_activity(platform, backend)
    with platform.sessions() as db:
        after = db.get(Resource, ep.id).last_activity_at
    assert after and (before is None or after > before)


@needs_replica
def test_the_isolation_canary_probes_the_read_string(settings, monkeypatch):
    from control_plane import isolation_canary as IC
    from tests.isolation_helpers import admin_exec, drop_all_branch_databases

    monkeypatch.setenv("CP_PG_ENDPOINT_REPLICA_PORT", str(REPLICA_PORT))
    app = create_app(dataclasses.replace(settings, metrics_token="mt", pg_endpoint_mode="direct",
                                         pg_endpoint_read_host="127.0.0.1", pg_endpoint_read_port=REPLICA_PORT))
    with TestClient(app) as c:
        def tick():
            app.state.controller.run_until_idle(200)
            clock.advance(2)

        api = IC.Api(c, sleep=lambda s: None, patience_s=0)
        accounts = lambda e, p: IC.ensure_account(app.state.platform.sessions, e, p)  # noqa: E731
        logs: list[str] = []
        try:
            creds = IC.setup(api, None, accounts=accounts, tick=tick, log=logs.append)
            assert all(t.get("pg_login", {}).get("password") for t in creds["tenants"].values())
            assert not any(t["pg_login"]["password"] in line for t in creds["tenants"].values() for line in logs)
            # Idempotent: a second setup keeps the login and its password.
            assert IC.setup(api, json.loads(json.dumps(creds)), accounts=accounts, tick=tick) == creds
            _replayed()
            rep = IC.run(api, creds)
            assert rep.passed, rep.lines()
            assert rep.controls["a"][IC.PG_READ] and rep.controls["b"][IC.PG_READ]
            got = {(o.probe, o.direction): o.outcome for o in rep.outcomes if o.probe.startswith("pg_read.")}
            assert got == {("pg_read.other_database", "a->b"): "refused", ("pg_read.other_database", "b->a"): "refused",
                           ("pg_read.write_refused", "a->a"): "refused", ("pg_read.write_refused", "b->b"): "refused"}
            text = "\n".join(rep.lines()) + json.dumps(rep.payload())
            assert not any(t["pg_login"]["password"] in text for t in creds["tenants"].values())
            # A hole: A's login given CONNECT on B's database. The canary says so.
            a, b = (IC.Side(k, dict(creds["tenants"][k])) for k in ("a", "b"))
            for x in (a, b):
                IC.prepare(api, x, True)
            admin_exec(f'GRANT CONNECT ON DATABASE "{b.ids["database"]}" TO "{a.creds["pg_login"]["user"]}"')
            try:
                _replayed()
                rep = IC.run(api, creds)
            finally:
                admin_exec(f'REVOKE CONNECT ON DATABASE "{b.ids["database"]}" FROM "{a.creds["pg_login"]["user"]}"')
            assert ("pg_read.other_database", "a->b") in {(o.probe, o.direction) for o in rep.breaches}, rep.lines()
        finally:
            drop_all_branch_databases(app)


# ---- through PgBouncer, configured as CloudNativePG configures the read Pooler ---------------------------

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _self_signed(directory: Path) -> None:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "engine-pooler-read")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=1)).sign(key, hashes.SHA256()))
    (directory / "tls.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                          serialization.NoEncryption()))
    (directory / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class LocalPooler:
    """A PgBouncer in front of the standby with the read Pooler's settings: auth_query as
    cp_pooler_auth in `postgres`, auth_type hba with the controller's rules (then the catch-all rule
    CloudNativePG appends), TLS required of clients, transaction mode, the Pooler's parameters."""

    def __init__(self, auth_password: str):
        self.dir = Path(tempfile.mkdtemp(prefix="pg-ro-bouncer-", dir="/tmp"))
        self.port = _free_port()
        _self_signed(self.dir)
        params = dict(_deploy_module().PARAMETERS)
        lines = ["[databases]", f"* = host=127.0.0.1 port={REPLICA_PORT}", "[pgbouncer]",
                 "listen_addr = 127.0.0.1", f"listen_port = {self.port}", "unix_socket_dir =",
                 "auth_type = hba", f"auth_hba_file = {self.dir}/pg_hba.conf", f"auth_file = {self.dir}/userlist.txt",
                 f"auth_user = {E.POOLER_AUTH_USER}", f"auth_query = {_deploy_module().AUTH_QUERY}",
                 "auth_dbname = postgres", "pool_mode = transaction",
                 f"client_tls_key_file = {self.dir}/tls.key", f"client_tls_cert_file = {self.dir}/tls.crt",
                 f"logfile = {self.dir}/pgbouncer.log", f"pidfile = {self.dir}/pgbouncer.pid"]
        lines += [f"{k} = {v}" for k, v in params.items()]
        (self.dir / "pgbouncer.ini").write_text("\n".join(lines) + "\n")
        (self.dir / "userlist.txt").write_text(f'"{E.POOLER_AUTH_USER}" "{auth_password}"\n')
        self.hba(PO.rules([]))
        os.chmod(self.dir, 0o755)
        for f in self.dir.iterdir():
            os.chmod(f, 0o600)
        cmd = ["pgbouncer", str(self.dir / "pgbouncer.ini")]
        if os.geteuid() == 0:  # PgBouncer refuses to run as root
            subprocess.run(["chown", "-R", "postgres", str(self.dir)], check=True)
            cmd = ["runuser", "-u", "postgres", "--"] + cmd
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while True:
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    break
            assert time.monotonic() < deadline and self.proc.poll() is None, self.log()
            time.sleep(0.05)

    def hba(self, rules: list[str]) -> None:
        # The rules the controller writes, then the catch-all rule CloudNativePG appends after them.
        (self.dir / "pg_hba.conf").write_text("\n".join(rules + ["host all all 0.0.0.0/0 scram-sha-256"]) + "\n")
        if getattr(self, "proc", None):
            os.kill(int((self.dir / "pgbouncer.pid").read_text().strip()), signal.SIGHUP)  # CloudNativePG reloads
            time.sleep(0.5)

    def log(self) -> str:
        try:
            return (self.dir / "pgbouncer.log").read_text()[-2000:]
        except OSError:
            return ""

    def connect(self, user, password, database, sslmode="require"):
        return psycopg.connect(host="127.0.0.1", port=self.port, dbname=database, user=user, password=password,
                               sslmode=sslmode, connect_timeout=5)

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


@needs_pgbouncer
def test_through_pgbouncer_as_the_read_pooler(rc, rapp):
    """The read Pooler's path end to end, locally: an allow-listed login works over TLS on the
    standby; plaintext, writes, another project's database, an address off the allow-list, the
    superuser and the auth user itself are refused."""
    s = account(rc)
    _, t, h = org(rc, s)
    run(rapp, 5)
    pid_a = _project(rc, rapp, h, t, "a")
    a_info, a = _on(rc, h, pid_a)
    b_info, b = _on(rc, h, _project(rc, rapp, h, t, "b"))
    backend = rapp.state.platform.registry.get("mercury").backend
    E.ensure_platform_roles(backend, "auth-user-test-password")
    _sql(rc, h, pid_a, "create table items (id int primary key); insert into items values (1)")
    _replayed()
    bouncer = LocalPooler("auth-user-test-password")
    try:
        # Closed by default: nothing is let in before a project lists an address.
        with pytest.raises(psycopg.OperationalError):
            bouncer.connect(a_info["user"], a["password"], a_info["database"]).close()
        # The controller's rules for A (from 127.0.0.1) and B (from elsewhere).
        bouncer.hba(PO.rules([(a_info["database"], [a_info["user"]], ["127.0.0.1/32"]),
                              (b_info["database"], [b_info["user"]], ["198.51.100.0/24"])]))
        with bouncer.connect(a_info["user"], a["password"], a_info["database"]) as c:
            assert c.execute("select pg_is_in_recovery(), count(*) from items").fetchone() == (True, 1)
            assert c.pgconn.ssl_in_use  # TLS between the client and PgBouncer
            with pytest.raises(psycopg.errors.ReadOnlySqlTransaction) as e:
                c.execute("insert into items values (2)")
            assert "cannot execute INSERT in a read-only transaction" in str(e.value)
        # Plaintext: refused before anything else.
        with pytest.raises(psycopg.OperationalError):
            bouncer.connect(a_info["user"], a["password"], a_info["database"], sslmode="disable").close()
        # A's login at B's database: no rule names it.
        with pytest.raises(psycopg.OperationalError):
            bouncer.connect(a_info["user"], a["password"], b_info["database"]).close()
        # B's login from an address not on B's list.
        with pytest.raises(psycopg.OperationalError):
            bouncer.connect(b_info["user"], b["password"], b_info["database"]).close()
        # The superuser and the auth user: the lookup doesn't answer for them, and no rule names them.
        for user, pw in (("postgres", "postgres"), (E.POOLER_AUTH_USER, "auth-user-test-password")):
            with pytest.raises(psycopg.OperationalError):
                bouncer.connect(user, pw, "postgres").close()
        # A's address taken off A's list: refused from then on (CloudNativePG reloads; no restart).
        bouncer.hba(PO.rules([(a_info["database"], [a_info["user"]], ["198.51.100.0/24"])]))
        with pytest.raises(psycopg.OperationalError):
            bouncer.connect(a_info["user"], a["password"], a_info["database"]).close()
        assert "rejected" in bouncer.log() or "login" in bouncer.log()
    finally:
        bouncer.close()


def test_no_secret_reaches_a_command_line_or_a_log_in_the_new_code():
    for f in ("deploy/aws/pg_endpoint.py", "control_plane/strata/pipelines/endpoint.py"):
        text = (ROOT / f).read_text()
        assert "--from-literal" not in text and "PGPASSWORD=" not in text
    src = (ROOT / "control_plane/strata/pipelines/endpoint.py").read_text()
    on = src[src.index("def on_replicas("):src.index("def replica_sessions(")]
    assert not re.search(r"log\.\w+\([^)]*(password|url)", on)


def test_the_pooler_list_reaches_helm_as_one_value():
    # Helm splits --set values at commas: CI's rehearsal failed with "key engine-pooler-session has
    # no value" until the list passed as one string escaped them.
    src = (ROOT / "deploy/aws/deploy.sh").read_text()
    line = next(x for x in src.splitlines() if "config.CP_PG_ENDPOINT_POOLERS=" in x)
    assert "config.CP_PG_ENDPOINT_POOLERS=${names//,/\\\\,}" in line, line
