"""deploy.sh downloads third-party Helm charts with retries (fetch_chart, retry_net): a GitHub
release fetch failed ("failed to fetch ... : 618") on two staging runs in a row. The download is
retried; the install runs once, from the downloaded file."""
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = (ROOT / "deploy/aws/deploy.sh").read_text()
CNPG_VERSION = re.search(r'^CNPG_CHART_VERSION="\$\{CNPG_CHART_VERSION:-([^}]+)\}"', DEPLOY, re.M).group(1)


def _functions(*names: str) -> str:
    out = []
    for n in names:
        m = re.search(rf"^{n}\(\) {{.*?^}}\n", DEPLOY, re.S | re.M)
        assert m, n
        out.append(m.group(0))
    return "\n".join(out)


def _run(tmp_path: Path, fail_first: int, pin: str = "", content: str = "chart",
         cache: Path | None = None) -> subprocess.CompletedProcess:
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    count = tmp_path / "pulls"
    # A fake helm: `helm pull` fails `fail_first` times, then writes the chart file.
    (bin_ / "helm").write_text(f"""#!/bin/bash
if [ "$1" = pull ]; then
  n=$(cat {count} 2>/dev/null || echo 0); echo $((n + 1)) > {count}
  [ "$n" -lt {fail_first} ] && {{ echo "Error: failed to fetch: 618" >&2; exit 1; }}
  for a in "$@"; do [ "$prev" = -d ] && dir=$a; [ "$prev" = --version ] && v=$a; prev=$a; done
  echo {content} > "$dir/cloudnative-pg-$v.tgz"
fi
exit 0
""")
    (bin_ / "helm").chmod(0o755)
    (bin_ / "sleep").write_text("#!/bin/sh\nexit 0\n")  # no real waiting in the test
    (bin_ / "sleep").chmod(0o755)
    cache = cache or tmp_path / "cache"
    script = (f'CHART_CACHE="{cache}"\ndie() {{ echo "$*" >&2; exit 1; }}\n'
              + _functions("retry_net", "chart_sha256", "fetch_chart")
              + f'\nfetch_chart cnpg/cloudnative-pg {CNPG_VERSION} "{pin}"\n')
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}
    return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)


def test_a_chart_download_that_fails_now_and_then_is_retried(tmp_path):
    r = _run(tmp_path, fail_first=2)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == f"{tmp_path}/cache/cloudnative-pg-{CNPG_VERSION}.tgz"
    assert (tmp_path / "pulls").read_text().strip() == "3"  # two failures, then the download
    assert r.stderr.count("retrying") == 2


def test_a_chart_that_never_downloads_fails_after_five_tries(tmp_path):
    r = _run(tmp_path, fail_first=99)
    assert r.returncode != 0 and r.stdout.strip() == ""
    assert (tmp_path / "pulls").read_text().strip() == "5"


def test_every_third_party_chart_is_installed_from_the_downloaded_file():
    for chart in ("cnpg/cloudnative-pg", "external-secrets/external-secrets", "eks/aws-load-balancer-controller",
                  "kyverno/kyverno"):
        assert f"fetch_chart {chart} " in DEPLOY, chart
    for name in ("cnpg", "external-secrets", "aws-load-balancer-controller", "kyverno"):
        assert re.search(rf'helm upgrade --install {name} "\$chart"', DEPLOY), name


# ---- integrity (threat-model review): pinned SHA-256, a private cache -------------------------------

def _sha(text: str) -> str:
    import hashlib

    return hashlib.sha256((text + "\n").encode()).hexdigest()


def test_a_pinned_chart_is_installed_only_when_its_sha256_matches(tmp_path):
    ok = _run(tmp_path, fail_first=0, pin=_sha("chart"))
    assert ok.returncode == 0 and ok.stdout.strip().endswith(f"cloudnative-pg-{CNPG_VERSION}.tgz"), ok.stderr
    (tmp_path / "x").mkdir()
    bad = _run(tmp_path / "x", fail_first=0, pin=_sha("chart"), content="evil")
    assert bad.returncode != 0 and bad.stdout.strip() == "" and "not installing it" in bad.stderr
    assert not (tmp_path / "x" / "cache" / f"cloudnative-pg-{CNPG_VERSION}.tgz").exists()  # the bad copy is gone


def test_a_tampered_cached_chart_is_downloaded_again(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    (cache / f"cloudnative-pg-{CNPG_VERSION}.tgz").write_text("planted\n")
    r = _run(tmp_path, fail_first=0, pin=_sha("chart"), cache=cache)
    assert r.returncode == 0, r.stderr
    assert (cache / f"cloudnative-pg-{CNPG_VERSION}.tgz").read_text() == "chart\n"


def test_a_shared_or_foreign_chart_cache_is_refused(tmp_path):
    cache = tmp_path / "shared"
    cache.mkdir()
    cache.chmod(0o777)
    r = _run(tmp_path, fail_first=0, pin=_sha("chart"), cache=cache)
    assert r.returncode != 0 and "must be yours and private" in r.stderr


def test_the_default_chart_cache_is_per_user_and_every_chart_passes_its_pin():
    assert 'CHART_CACHE="${CHART_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/cp-charts}"' in DEPLOY
    assert "/tmp/cp-charts" not in DEPLOY
    for chart, var in (("cnpg/cloudnative-pg", "CNPG"), ("external-secrets/external-secrets", "ESO"),
                       ("eks/aws-load-balancer-controller", "LBC"), ("kyverno/kyverno", "KYVERNO")):
        assert f'fetch_chart {chart} "${var}_CHART_VERSION" "${var}_CHART_SHA256"' in DEPLOY, chart


def test_every_chart_has_a_pinned_sha256():
    """Pinned from two independent downloads (CI's rehearsal and staging) that agreed. A Renovate
    bump of a version must update its pin too, or the deploy refuses the new chart."""
    for var in ("CNPG", "LBC", "ESO", "KYVERNO"):
        m = re.search(rf'^{var}_CHART_SHA256="\$\{{{var}_CHART_SHA256-([0-9a-f]*)\}}"', DEPLOY, re.M)
        assert m and len(m.group(1)) == 64, var


# ---- CloudNativePG: the chart, its operator and PgBouncer move together (docs/runbooks/cnpg-upgrade.md) ----

# chart -> (operator appVersion, the PgBouncer that operator ships as its default). A bump adds its row,
# checked against the release (the chart's Chart.yaml, pkg/versions/versions.go at the tag).
CNPG_RELEASES = {"0.23.0": ("1.25.0", "1.23.0"), "0.29.2": ("1.30.2", "1.26.1")}


def _pg_endpoint(env: dict | None = None):
    import importlib.util

    old = {k: os.environ.get(k) for k in (env or {})}
    os.environ.update(env or {})
    try:
        spec = importlib.util.spec_from_file_location("pg_endpoint_pins", ROOT / "deploy/aws/pg_endpoint.py")
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_the_cnpg_chart_operator_and_pgbouncer_pins_agree():
    operator = re.search(r'^CNPG_OPERATOR_IMAGE="\$\{CNPG_OPERATOR_IMAGE:-([^}]+)\}"', DEPLOY, re.M).group(1)
    app, pgb = CNPG_RELEASES[CNPG_VERSION]
    assert operator.startswith(f"ghcr.io/cloudnative-pg/cloudnative-pg:{app}@sha256:"), operator
    assert _pg_endpoint().PGBOUNCER_IMAGE.startswith(f"ghcr.io/cloudnative-pg/pgbouncer:{pgb}@sha256:")


def test_the_upgrade_rehearsal_starts_from_an_older_consistent_set():
    """deploy/ci/cnpg-upgrade-from.env: what staging runs; a known release, never newer than deploy.sh's
    (the same once an upgrade has reached staging, older while the next one is in review)."""
    text = (ROOT / "deploy/ci/cnpg-upgrade-from.env").read_text()
    pins = dict(line.split("=", 1) for line in text.splitlines() if line and not line.startswith("#"))
    assert set(pins) == {"CNPG_CHART_VERSION", "CNPG_CHART_SHA256", "CNPG_OPERATOR_IMAGE", "PGBOUNCER_IMAGE"}
    app, pgb = CNPG_RELEASES[pins["CNPG_CHART_VERSION"]]
    assert re.fullmatch(r"[0-9a-f]{64}", pins["CNPG_CHART_SHA256"])
    assert re.fullmatch(rf"ghcr\.io/cloudnative-pg/cloudnative-pg:{re.escape(app)}@sha256:[0-9a-f]{{64}}",
                        pins["CNPG_OPERATOR_IMAGE"])
    assert _pg_endpoint({"PGBOUNCER_IMAGE": pins["PGBOUNCER_IMAGE"]}).PGBOUNCER_IMAGE == pins["PGBOUNCER_IMAGE"]
    assert pins["PGBOUNCER_IMAGE"].startswith(f"ghcr.io/cloudnative-pg/pgbouncer:{pgb}@sha256:")
    older = tuple(int(x) for x in pins["CNPG_CHART_VERSION"].split("."))
    assert older <= tuple(int(x) for x in CNPG_VERSION.split(".")), "the rehearsal can't start from a newer chart"


def test_an_unpinned_pgbouncer_override_is_refused():
    for bad in ("ghcr.io/cloudnative-pg/pgbouncer:1.26.1", "registry.invalid/pgbouncer:1@sha256:" + "0" * 64):
        r = subprocess.run(["python3", str(ROOT / "deploy/aws/pg_endpoint.py"), "poolers", "on"], capture_output=True,
                           text=True, env={**os.environ, "PGBOUNCER_IMAGE": bad}, timeout=60)
        assert r.returncode != 0 and "PGBOUNCER_IMAGE must be" in (r.stderr + r.stdout), bad


def test_the_operator_and_its_crds_go_first_and_the_engine_rolls_by_switchover():
    body = _functions("operator")
    # The CRDs come with the chart (templates/crds), so `helm upgrade` updates them; then they are checked.
    assert body.index("engine_rollout") < body.index('helm upgrade --install cnpg "$chart"') < body.index("cnpg_crds_check")
    assert "--show-only templates/crds/crds.yaml" in _functions("cnpg_crds_check")
    roll = _functions("engine_rollout")
    assert '"primaryUpdateStrategy":"unsupervised","primaryUpdateMethod":"switchover"' in roll
    engine = _functions("engine")
    assert "primaryUpdateStrategy: unsupervised" in engine and "primaryUpdateMethod: switchover" in engine
    dep = _functions("deploy")
    steps = ('policies "$mode"', "\n  operator", 'engine-pooler-tx >/dev/null 2>&1; then pg_endpoint "$mode"',
             'engine "$mode"', "wait_cluster engine")
    order = [dep.index(s) for s in steps]
    assert order == sorted(order), order
    # wait_cluster waits for the rolling update, not only for Ready.
    wait = _functions("wait_cluster")
    assert "bootstrap-controller" in wait and "$CNPG_OPERATOR_IMAGE" in wait and "condition=Ready" in wait
    assert "writer_operator_check" in dep


def _crd_check_script() -> str:
    body = _functions("cnpg_crds_check")
    return body[body.index("import json"):body.index("\nPY\n")]


def test_the_crd_check_refuses_stale_crds(tmp_path):
    """cnpg_crds_check's comparison: a CRD missing, or one without a field the chart's has, fails."""
    import json

    def crd(name, spec_props):
        return {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": name},
                "spec": {"versions": [{"name": "v1", "served": True, "schema": {"openAPIV3Schema": {
                    "properties": {"spec": {"properties": spec_props}}}}}]}}

    chart = [crd("clusters.postgresql.cnpg.io", {"primaryLease": {"type": "object"}, "instances": {"type": "integer"}}),
             crd("databaseroles.postgresql.cnpg.io", {})]
    (tmp_path / "crds.json").write_text(json.dumps({"kind": "List", "items": chart}))
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "kubectl").write_text(f"#!/bin/sh\ncat {tmp_path / 'crds.json'}\n")  # create --dry-run=client -o json
    (bin_ / "kubectl").chmod(0o755)
    script = tmp_path / "check.py"
    script.write_text(_crd_check_script())
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}

    def run(live):
        (tmp_path / "live.json").write_text(json.dumps({"items": live}))
        return subprocess.run(["python3", str(script), "unused.yaml", str(tmp_path / "live.json")], env=env,
                              capture_output=True, text=True, timeout=60)

    assert run(chart).returncode == 0
    stale = [crd("clusters.postgresql.cnpg.io", {"instances": {"type": "integer"}})]
    r = run(stale)
    assert r.returncode == 1, r.stderr
    assert "databaseroles.postgresql.cnpg.io: missing" in r.stderr and ".spec.primaryLease" in r.stderr


def test_the_api_and_sandboxes_get_time_to_start_before_liveness_counts():
    # Staging, 2026-12-06: on a CPU-busy node the API took over a minute to listen, and a liveness
    # probe with a 20 s delay killed it in a loop (exit 137). A startup probe gates the liveness probe.
    for name in ("deployment-api.yaml", "sandbox.yaml"):
        text = (ROOT / "deploy/helm/control-plane/templates" / name).read_text()
        start = re.search(r"startupProbe:\n(?:            .*\n)+", text)
        assert start, name
        period = int(re.search(r"periodSeconds: (\d+)", start.group(0)).group(1))
        tries = int(re.search(r"failureThreshold: (\d+)", start.group(0)).group(1))
        assert period * tries >= 180, name
        live = re.search(r"livenessProbe:\n(?:            .*\n)+", text).group(0)
        assert "initialDelaySeconds" not in live, name
