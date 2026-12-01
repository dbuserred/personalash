"""CI splits the suite into shards (CP_TEST_SHARD, tests/conftest.py). Together they must run every
test exactly once: a test in no shard would never run in CI, one in two would run twice."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ["tests/test_capacity.py", "tests/test_spend.py", "tests/test_shards.py", "tests/test_migrations.py",
         "tests/test_availability.py"]


def _collect(shard: str | None) -> list[str]:
    env = {k: v for k, v in os.environ.items() if k != "CP_TEST_SHARD"}
    if shard:
        env["CP_TEST_SHARD"] = shard
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *FILES],
                         cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert out.returncode in (0, 5), out.stdout + out.stderr  # 5: a shard with nothing in it
    return [line for line in out.stdout.splitlines() if "::" in line]


def test_shards_run_every_test_exactly_once():
    everything = _collect(None)
    parts = [_collect(f"{k}/3") for k in (1, 2, 3)]
    together = [t for part in parts for t in part]
    assert sorted(together) == sorted(everything)  # nothing lost, nothing twice
    for part in parts:  # whole files: a file's tests stay in one shard
        files = {t.split("::")[0] for t in part}
        assert not any(f in {t.split("::")[0] for p in parts if p is not part for t in p} for f in files)
