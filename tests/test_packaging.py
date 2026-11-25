"""The image installs the control plane as a wheel built from a clean copy of the source
(Dockerfile: COPY pyproject.toml README.md LICENSE, then control_plane). Every file the package
reads at runtime must be in that wheel, not only in the source tree the tests run from."""
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_the_wheel_carries_every_non_python_file_the_package_reads(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        shutil.copy(ROOT / name, src / name)
    shutil.copytree(ROOT / "control_plane", src / "control_plane",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    out = tmp_path / "out"
    subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "-q", "-w", str(out), str(src)],
                   check=True, cwd=tmp_path)
    names = set(zipfile.ZipFile(next(out.glob("*.whl"))).namelist())
    wanted = {str(p.relative_to(src)) for p in (src / "control_plane").rglob("*")
              if p.is_file() and p.suffix != ".py"}
    assert wanted and wanted <= names, f"missing from the wheel: {sorted(wanted - names)}"
