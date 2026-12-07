"""Which CI jobs a pull request needs (.github/workflows/test.yml, the `changes` job).

    git diff --name-only <base> HEAD | python3 deploy/ci/ci_tier.py        (a pull request)
    python3 deploy/ci/ci_tier.py --all                (the weekly run, a manual run: every configuration)

Prints the step outputs, one name=value per line:
  tier    light | deploy | full
  full    true only for full: the app's jobs (clients, loadtest, demo, image-arm64)
  deploy  true for deploy and full: the jobs that deploy (deploy, staging-rehearsal)
  matrix  the pytest matrix

The tiers:
  light   only docs, alert rules and their tests, and Terraform: the Python tests (3.13, Postgres)
  deploy  only deploy/ (aws, helm, ci, monitoring) and tests that read deploy/: those tests once,
          and the deploy, the kind rehearsal, infra and the scans
  full    anything else (the app, the Dockerfile, the workflows, a test of the app): every job, and
          the Python tests in production's configuration (3.13, Postgres)

A pull request runs the Python tests in one configuration, to save CI minutes; the weekly run on main
and a manual run (--all) run them on every supported Python, on SQLite and on Postgres.

The pytest matrix always has every configuration and shard, because branch protection requires each
by name. A job this tier doesn't need has mode "skip": it starts, skips its steps and passes.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIGS = [("3.11", "sqlite"), ("3.12", "sqlite"), ("3.13", "sqlite"), ("3.13", "postgres")]
SHARDS = 4
PR_CONFIG = ("3.13", "postgres")  # production's: the one a pull request runs
LIGHT = re.compile(r"(\.md$|^docs/|^deploy/monitoring/(rules|tests)/|^deploy/aws/terraform/)")
DEPLOY = re.compile(r"^deploy/(aws|helm|ci|monitoring)/|^tests/admission/")
TEST_FILE = re.compile(r"^tests/test_[a-z0-9_]+\.py$")


def reads_deploy(path: str) -> bool:
    """A test file about deploy/ (it names a file there); a deleted or unreadable one is not."""
    try:
        return "deploy/" in (ROOT / path).read_text()
    except OSError:
        return False


def tier(files: list[str]) -> str:
    files = [f for f in files if f.strip()]
    if not files:
        return "full"
    if all(LIGHT.search(f) for f in files):
        return "light"
    if all(LIGHT.search(f) or DEPLOY.search(f) or (TEST_FILE.match(f) and reads_deploy(f)) for f in files):
        return "deploy"
    return "full"


def deploy_tests() -> list[str]:
    return sorted(str(p.relative_to(ROOT)) for p in (ROOT / "tests").glob("test_*.py") if "deploy/" in p.read_text())


def matrix(t: str, every_config: bool = False) -> dict:
    include = []
    for py, store in CONFIGS:
        for k in range(1, SHARDS + 1):
            mode, files = "shard", ""
            if not every_config and t in ("light", "full") and (py, store) != PR_CONFIG:
                mode = "skip"
            elif t == "deploy":
                # One job runs the deploy tests; the others pass without running.
                mode = "files" if (py, store, k) == ("3.13", "postgres", 1) else "skip"
                files = " ".join(deploy_tests()) if mode == "files" else ""
            include.append({"python-version": py, "metadata-store": store, "shard": f"{k}/{SHARDS}",
                            "mode": mode, "files": files})
    return {"include": include}


def main(argv: list[str]) -> int:
    files = [] if "--all" in argv else sys.stdin.read().splitlines()
    t = "full" if "--all" in argv else tier(files)
    print(f"tier={t}")
    print(f"full={'true' if t == 'full' else 'false'}")
    print(f"deploy={'true' if t in ('deploy', 'full') else 'false'}")
    print(f"matrix={json.dumps(matrix(t, every_config='--all' in argv))}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
