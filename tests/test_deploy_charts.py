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


def _run(tmp_path: Path, fail_first: int) -> subprocess.CompletedProcess:
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    count = tmp_path / "pulls"
    # A fake helm: `helm pull` fails `fail_first` times, then writes the chart file.
    (bin_ / "helm").write_text(f"""#!/bin/bash
if [ "$1" = pull ]; then
  n=$(cat {count} 2>/dev/null || echo 0); echo $((n + 1)) > {count}
  [ "$n" -lt {fail_first} ] && {{ echo "Error: failed to fetch: 618" >&2; exit 1; }}
  for a in "$@"; do [ "$prev" = -d ] && dir=$a; [ "$prev" = --version ] && v=$a; prev=$a; done
  echo chart > "$dir/cloudnative-pg-$v.tgz"
fi
exit 0
""")
    (bin_ / "helm").chmod(0o755)
    (bin_ / "sleep").write_text("#!/bin/sh\nexit 0\n")  # no real waiting in the test
    (bin_ / "sleep").chmod(0o755)
    script = (f'CHART_CACHE="{tmp_path}/cache"\n' + _functions("retry_net", "fetch_chart")
              + '\nfetch_chart cnpg/cloudnative-pg 0.23.0\n')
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
    for chart in ("cnpg/cloudnative-pg", "external-secrets/external-secrets", "eks/aws-load-balancer-controller"):
        assert f"fetch_chart {chart} " in DEPLOY, chart
    for name in ("cnpg", "external-secrets", "aws-load-balancer-controller"):
        assert re.search(rf'helm upgrade --install {name} "\$chart"', DEPLOY), name
