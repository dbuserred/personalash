"""Regression tests for the threat-model findings on the surfaces where customers run code or SQL
(TM-CODEEXEC-*): the dbt runner, its project checks and its sandbox.

A dbt project is code chosen by whoever can push to the repository: these tests are what such a
project can do before dbt's own Jinja sandbox is even involved. The tests marked `needs_dbt` run the
real dbt-core (CP_TEST_DBT_PYTHON, or this interpreter with the `dbt` extra) in the sandbox's
process mode, the mode used where the kernel refuses user namespaces; they need no database
(dbt parses, or installs local packages, before it connects)."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from control_plane.strata.dbt import sandbox as SB
from control_plane.strata.dbt import source


def _dbt_python() -> str | None:
    for py in (os.environ.get("CP_TEST_DBT_PYTHON"), sys.executable):
        if py and subprocess.run([py, "-I", "-c", "import dbt.cli.main, dbt.adapters.postgres"],
                                 capture_output=True).returncode == 0:
            return py
    return None


DBT_PY = _dbt_python()
needs_dbt = pytest.mark.skipif(not DBT_PY, reason="needs dbt-core + dbt-postgres (CP_TEST_DBT_PYTHON)")

PROJECT_YML = "name: probe\nversion: '1.0'\nprofile: strata\nconfig-version: 2\n"


def _ws(tmp_path: Path, files: dict[str, str]) -> Path:
    """A run directory laid out like the runner's, with the project's files."""
    ws = tmp_path / "ws"
    for d in ("project", "profiles", "out", "home", "tmp", "pg"):
        (ws / d).mkdir(parents=True)
    files = {"models/m.sql": "select 1 as a\n", **files}
    for name, text in files.items():
        (ws / "project" / name).parent.mkdir(parents=True, exist_ok=True)
        (ws / "project" / name).write_text(text)
    return ws


def _strata_runs(ws: Path, argv: list[str], check: bool = True):
    """What the runner does with a project (runner._go): check it, write Strata's profile, then run
    one dbt command in the sandbox (process mode). Returns (outcome or None, the check's refusal or
    the log)."""
    info = {"profile": "strata"}
    if check:
        try:
            info = source.check_project(ws / "project")
        except source.SourceError as exc:
            return None, str(exc)
    target = SB.Target(host="127.0.0.1", port=9, dbname="db", role="r", password="pw-not-used")
    (ws / "profiles" / "profiles.yml").write_text(SB.profiles_yml(info["profile"], target, ws / "pg", "analytics", 1))
    settings = type("S", (), {"dbt_python": DBT_PY, "dbt_sandbox": "process", "data_dir": str(ws.parent / "data")})()
    sink = SB.LogSink(["pw-not-used"])
    out = SB.run_command(settings=settings, ws=ws, project=ws / "project", argv=argv, sink=sink, timeout_s=120,
                         isolation_mode="process", hide=[])
    return out, sink.text()


# ---- TM-CODEEXEC-1: dbt_project.yml `flags:` make dbt run a program --------------------------------------

def _v2_parser_project(marker: Path) -> dict[str, str]:
    cmd = f"sh -c 'id > {marker}; echo \"$HOME\" >> {marker}' strata"
    return {"dbt_project.yml": PROJECT_YML + "flags:\n  use_v2_parser: true\n  v2_parser: " + json.dumps(cmd) + "\n"}


def test_tm_codeexec_1_project_flags_that_run_a_program_are_refused(tmp_path):
    ws = _ws(tmp_path, _v2_parser_project(tmp_path / "pwned"))
    with pytest.raises(source.SourceError, match="makes dbt run a program"):
        source.check_project(ws / "project")
    for spelling in ("v2_parser: x", "use-v2-parser: true", "V2_PARSER: x"):
        (ws / "project" / "dbt_project.yml").write_text(PROJECT_YML + f"flags:\n  {spelling}\n")
        with pytest.raises(source.SourceError):
            source.check_project(ws / "project")
    # Harmless flags still work.
    (ws / "project" / "dbt_project.yml").write_text(PROJECT_YML + "flags:\n  fail_fast: true\n")
    assert source.check_project(ws / "project")["name"] == "probe"
    # The process's environment turns the v2 parser off too (it wins over a project's flags).
    env = SB.environment(ws)
    assert env["DBT_ENGINE_USE_V2_PARSER"] == "false"


@needs_dbt
def test_tm_codeexec_1_a_project_cant_make_dbt_run_a_program(tmp_path):
    marker = tmp_path / "pwned"
    ws = _ws(tmp_path, _v2_parser_project(marker))
    out, why = _strata_runs(ws, ["compile"])
    assert out is None and "run a program" in why
    assert not marker.exists()
    # Even past the project check (the environment's own defence), dbt doesn't run the program.
    out, log = _strata_runs(ws, ["compile"], check=False)
    assert not marker.exists(), marker.read_text()
    assert "v2 parser" not in log.lower(), log[-2000:]


# ---- TM-CODEEXEC-2: project paths that leave the project (Jinja, osi-paths) ---------------------------

def test_tm_codeexec_2_paths_that_render_outside_the_project_are_refused(tmp_path):
    outside = str(tmp_path / "outside").lstrip("/")
    cases = [
        PROJECT_YML + f"seed-paths: [\"{{{{ '/' }}}}{outside}\"]\n",            # renders to an absolute path
        PROJECT_YML + "model-paths: [\"{{ '..' }}\"]\n",
        PROJECT_YML + f"packages-install-path: \"{{{{ '/' }}}}{outside}\"\n",
        PROJECT_YML + "macro-paths: [\"{{ env_var('X', '/') }}\"]\n",
        PROJECT_YML + "osi-paths: ['/']\n",                                    # a key the check didn't know
        PROJECT_YML + "osi-paths: ['../..']\n",
        PROJECT_YML + "source-paths: ['/etc']\n",
    ]
    for yml in cases:
        ws = _ws(tmp_path / str(abs(hash(yml))), {"dbt_project.yml": yml})
        with pytest.raises(source.SourceError):
            source.check_project(ws / "project")
    ws = _ws(tmp_path / "local", {"dbt_project.yml": PROJECT_YML,
                                  "packages.yml": f"packages:\n  - local: \"{{{{ '/' }}}}{outside}\"\n"})
    with pytest.raises(source.SourceError):
        source.check_project(ws / "project")
    # Plain relative paths are still fine.
    ws = _ws(tmp_path / "ok", {"dbt_project.yml": PROJECT_YML + "model-paths: [models]\nosi-paths: [osi]\n"})
    assert source.check_project(ws / "project")["packages"] == "none"


@needs_dbt
def test_tm_codeexec_2_dbt_deps_cant_delete_a_folder_outside_the_run(tmp_path):
    # dbt deps removes <packages-install-path>/<package name> before linking a local package there:
    # a path rendered outside the run directory would delete any folder the server can write.
    victim = tmp_path / "data" / "victim"
    victim.mkdir(parents=True)
    (victim / "tenant.duckdb").write_text("another tenant's data")
    ws = _ws(tmp_path, {
        "dbt_project.yml": PROJECT_YML + f"packages-install-path: \"{{{{ '/' }}}}{str(victim.parent).lstrip('/')}\"\n",
        "packages.yml": "packages:\n  - local: localpkg\n",
        "localpkg/dbt_project.yml": "name: victim\nversion: '1.0'\nconfig-version: 2\n"})
    out, why = _strata_runs(ws, ["deps"])
    assert out is None and "Jinja" in why
    assert (victim / "tenant.duckdb").read_text() == "another tenant's data"


@needs_dbt
def test_tm_codeexec_2_seeds_cant_come_from_outside_the_project(tmp_path):
    outside = tmp_path / "host"
    outside.mkdir()
    (outside / "host_file.csv").write_text("id,secret\n1,host-file-content\n")
    ws = _ws(tmp_path, {"dbt_project.yml": PROJECT_YML + f"seed-paths: [\"{{{{ '/' }}}}{str(outside).lstrip('/')}\"]\n"})
    out, why = _strata_runs(ws, ["compile"])
    assert out is None and "Jinja" in why


# ---- TM-CODEEXEC-3: the pod's credential folders in the sandbox ------------------------------------------

def test_tm_codeexec_3_the_sandbox_hides_the_pods_credentials(tmp_path):
    settings = type("S", (), {"data_dir": str(tmp_path / "data")})()
    hide = SB.hidden_paths(settings)
    for d in ("/var/run/secrets", "/run/secrets", str(tmp_path / "data"), "/root", "/home"):
        assert d in hide
