"""deploy.sh downloads third-party Helm charts with retries (fetch_chart, retry_net): a GitHub
release fetch failed ("failed to fetch ... : 618") on two staging runs in a row. The download is
retried; the install runs once, from the downloaded file."""
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = (ROOT / "deploy/aws/deploy.sh").read_text()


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
              + f'\nfetch_chart cnpg/cloudnative-pg 0.23.0 "{pin}"\n')
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}
    return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)


def test_a_chart_download_that_fails_now_and_then_is_retried(tmp_path):
    r = _run(tmp_path, fail_first=2)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == f"{tmp_path}/cache/cloudnative-pg-0.23.0.tgz"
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
    assert ok.returncode == 0 and ok.stdout.strip().endswith("cloudnative-pg-0.23.0.tgz"), ok.stderr
    (tmp_path / "x").mkdir()
    bad = _run(tmp_path / "x", fail_first=0, pin=_sha("chart"), content="evil")
    assert bad.returncode != 0 and bad.stdout.strip() == "" and "not installing it" in bad.stderr
    assert not (tmp_path / "x" / "cache" / "cloudnative-pg-0.23.0.tgz").exists()  # the bad copy is gone


def test_a_tampered_cached_chart_is_downloaded_again(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    (cache / "cloudnative-pg-0.23.0.tgz").write_text("planted\n")
    r = _run(tmp_path, fail_first=0, pin=_sha("chart"), cache=cache)
    assert r.returncode == 0, r.stderr
    assert (cache / "cloudnative-pg-0.23.0.tgz").read_text() == "chart\n"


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
