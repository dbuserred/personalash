"""CI's pip-audit checks the same optional extras the image installs.

The image ships `.[postgres,datasets,dbt,valkey]`; CI audited `.[postgres,dbt,valkey]`, so a
vulnerable pyarrow or pyiceberg (the datasets extra) would have shipped unflagged.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _extras(text: str, pattern: str) -> set[str]:
    m = re.search(pattern, text)
    assert m, pattern
    return {e.strip() for e in m.group(1).split(",")}


def test_pip_audit_covers_every_extra_the_image_installs():
    image = _extras((ROOT / "Dockerfile").read_text(), r"pip wheel [^\n]*'\.\[([^\]]+)\]'")
    audited = _extras((ROOT / ".github/workflows/test.yml").read_text(),
                      r"audit/bin/pip install -q '\.\[([^\]]+)\]' pip-audit")
    assert image <= audited, f"pip-audit skips {sorted(image - audited)}"
