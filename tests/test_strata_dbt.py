"""Strata transformations (control_plane/strata/dbt): dbt projects from the connected repository,
an upload or the starter; runs in the sandbox as the project's `<owner>_dbt` role; jobs and
schedules; lineage; dbt Cloud; the terminal and the assistant's tools; and a regression test for
every TM-DBT-* row in docs/threat-model.md (`test_tm_dbt_<n>_...`).

Real dbt: the tests that run dbt use the Python named by CP_TEST_DBT_PYTHON (or this one, when it
has dbt-core and dbt-postgres) against the real Postgres of CP_TEST_MERCURY_URL, and are skipped
without them. The sandbox's own guarantees (environment, network, filesystem) are also tested with
a fake `dbt` package, so they are checked even where dbt isn't installed."""
import dataclasses
import io
import json
import os
import subprocess
import sys
import tarfile
import time
import uuid
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app, errors
from control_plane.models import AuditEvent, StrataDbtJob, StrataDbtRun
from control_plane.strata.dbt import cloud as C
from control_plane.strata.dbt import jobs as J
from control_plane.strata.dbt import lineage as L
from control_plane.strata.dbt import sandbox as SB
from control_plane.strata.dbt import source as S
from tests.conftest import MERCURY_URL
from tests.test_strata_github import REPO, World, account, drop_databases, org, run
from tests.test_strata_github import gh  # noqa: F401  (the fixture)

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")


def _dbt_python() -> str | None:
    for py in (os.environ.get("CP_TEST_DBT_PYTHON"), sys.executable):
        if py and subprocess.run([py, "-I", "-c", "import dbt.cli.main, dbt.adapters.postgres"],
                                 capture_output=True).returncode == 0:
            return py
    return None


DBT_PY = _dbt_python()
needs_dbt = pytest.mark.skipif(not (MERCURY_URL and DBT_PY),
                               reason="needs dbt-core + dbt-postgres (CP_TEST_DBT_PYTHON) and CP_TEST_MERCURY_URL")
SECRET_ENV = "STRATA_TEST_PLATFORM_SECRET"


# ---- helpers ------------------------------------------------------------------------------------------

def tgz(entries) -> bytes:
    """A gzipped tar from [(TarInfo-ish dict)]: {"name", "data", "type", "linkname"}."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for e in entries:
            info = tarfile.TarInfo(e["name"])
            info.type = e.get("type", tarfile.REGTYPE)
            info.linkname = e.get("linkname", "")
            data = e.get("data", b"")
            info.size = len(data) if info.type == tarfile.REGTYPE else 0
            tf.addfile(info, io.BytesIO(data) if info.type == tarfile.REGTYPE else None)
    return buf.getvalue()


def mkzip(files: dict, *, attrs: dict | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zi = zipfile.ZipInfo(name)
            zi.compress_type = zipfile.ZIP_DEFLATED
            if attrs and name in attrs:
                zi.external_attr = attrs[name] << 16
            zf.writestr(zi, data)
    return buf.getvalue()


PROJECT_YML = "name: shop\nversion: '1.0'\nprofile: shop\nconfig-version: 2\nmodel-paths: [models]\n"


def project_files(models: dict | None = None, extra: dict | None = None, yml: str = PROJECT_YML) -> dict:
    files = {"dbt_project.yml": yml}
    for name, sql in (models or {"orders_mart": "select 1 as one"}).items():
        files[f"models/{name}.sql"] = sql
    files.update(extra or {})
    return files


# ---- archives (TM-DBT-6) -------------------------------------------------------------------------------

def test_tm_dbt_6_tarballs_unpack_only_the_dbt_folder_and_refuse_traversal_links_and_bombs(tmp_path):
    top = "acme-shop-abc1234"
    good = tgz([{"name": f"{top}/README.md", "data": b"hi"}, {"name": f"{top}/dbt/dbt_project.yml", "data": b"x"},
                {"name": f"{top}/dbt/models/a.sql", "data": b"select 1"},
                {"name": f"{top}/other/link", "type": tarfile.SYMTYPE, "linkname": "/etc/passwd"}])
    d = tmp_path / "ok"
    d.mkdir()
    assert S.extract_tarball(good, d, "dbt") == 2
    assert sorted(str(p.relative_to(d)) for p in d.rglob("*") if p.is_file()) == ["dbt_project.yml", "models/a.sql"]
    bad = {
        "traversal": [{"name": f"{top}/dbt/../../evil.sql", "data": b"x"}],
        "absolute": [{"name": f"/{top}/dbt/x.sql", "data": b"x"}],
        "symlink": [{"name": f"{top}/dbt/models/x.sql", "type": tarfile.SYMTYPE, "linkname": "/etc/passwd"}],
        "hardlink": [{"name": f"{top}/dbt/models/x.sql", "type": tarfile.LNKTYPE, "linkname": f"{top}/README.md"}],
        "device": [{"name": f"{top}/dbt/dev", "type": tarfile.CHRTYPE}],
        "fifo": [{"name": f"{top}/dbt/fifo", "type": tarfile.FIFOTYPE}],
        "big file": [{"name": f"{top}/dbt/big.sql", "data": b"x" * (S.MAX_FILE_BYTES + 1)}],
        "backslash": [{"name": f"{top}/dbt/..\\..\\x.sql", "data": b"x"}],
        "no folder": [{"name": f"{top}/README.md", "data": b"x"}],
    }
    for why, entries in bad.items():
        out = tmp_path / why.replace(" ", "_")
        out.mkdir()
        with pytest.raises(S.SourceError):
            S.extract_tarball(tgz(entries), out, "dbt")
        assert not (tmp_path / "evil.sql").exists()
    # A gzip bomb stops at the decompression cap, not at the end of the stream.
    class Zeros(io.RawIOBase):
        def __init__(self, n):
            self.n = n

        def readable(self):
            return True

        def readinto(self, b):
            k = min(len(b), self.n)
            b[:k] = bytes(k)
            self.n -= k
            return k

    bomb = io.BytesIO()
    with tarfile.open(fileobj=bomb, mode="w:gz", compresslevel=1) as tf:
        info = tarfile.TarInfo(f"{top}/huge.bin")  # outside dbt/: skipped, but still decompressed
        info.size = S.MAX_STREAM_BYTES + 1024 ** 2
        tf.addfile(info, io.BufferedReader(Zeros(info.size)))
        info = tarfile.TarInfo(f"{top}/dbt/dbt_project.yml")
        info.size = 1
        tf.addfile(info, io.BytesIO(b"x"))
    assert len(bomb.getvalue()) < S.MAX_DOWNLOAD_BYTES
    with pytest.raises(S.SourceError, match="unpacks to more than|couldn't be read"):
        S.extract_tarball(bomb.getvalue(), tmp_path / "ok2", "dbt")
    with pytest.raises(S.SourceError, match="larger than"):
        S.extract_tarball(b"\0" * (S.MAX_DOWNLOAD_BYTES + 1), tmp_path / "ok2", "dbt")


def test_tm_dbt_6_zip_uploads_refuse_traversal_links_bombs_and_lies(tmp_path):
    ok = mkzip({"shop/dbt_project.yml": PROJECT_YML, "shop/models/a.sql": "select 1"})
    d = tmp_path / "ok"
    d.mkdir()
    assert S.extract_zip(ok, d) == 2 and (d / "dbt_project.yml").is_file()  # one top folder: unpacked from inside
    cases = {
        "traversal": mkzip({"../evil.sql": "x"}),
        "absolute": mkzip({"/tmp/evil.sql": "x"}),
        "symlink": mkzip({"dbt_project.yml": PROJECT_YML, "models/l.sql": "/etc/passwd"},
                         attrs={"models/l.sql": 0o120777}),
        "device": mkzip({"dev": ""}, attrs={"dev": 0o020644}),
        "ratio": mkzip({"dbt_project.yml": PROJECT_YML, "models/z.sql": "a" * (S.MAX_FILE_BYTES - 1)}),
        "not a zip": b"PK\x03\x04 nope",
    }
    for why, data in cases.items():
        out = tmp_path / why.replace(" ", "_")
        out.mkdir()
        with pytest.raises(S.SourceError):
            S.extract_zip(data, out)
    assert not (tmp_path / "evil.sql").exists()
    # A member whose real size differs from what the zip declares.
    raw = bytearray(mkzip({"dbt_project.yml": PROJECT_YML}))
    i = raw.find(b"PK\x01\x02")  # the central directory's declared size
    raw[i + 24:i + 28] = (5).to_bytes(4, "little")
    with pytest.raises(S.SourceError):
        S.extract_zip(bytes(raw), tmp_path / "lie")
    with pytest.raises(S.SourceError, match="larger than"):
        S.check_zip(b"0" * (S.MAX_UPLOAD_BYTES + 1))


def _proj_dir(tmp_path, files) -> Path:
    d = tmp_path / uuid.uuid4().hex[:8]
    d.mkdir()
    S.extract_zip(mkzip(files), d)
    return d


def test_projects_are_checked_python_models_paths_and_remote_packages(tmp_path):
    info = S.check_project(_proj_dir(tmp_path, project_files(extra={"profiles.yml": "x: 1"})))
    assert info == {"name": "shop", "profile": "shop", "packages": "none"}
    with pytest.raises(S.SourceError, match="Python"):
        S.check_project(_proj_dir(tmp_path, project_files(extra={"models/py_model.py": "def model(dbt, s): ..."})))
    for key in ("model-paths: ['../../etc']", "target-path: /tmp/x", "packages-install-path: ../x"):
        with pytest.raises(S.SourceError, match="inside the project|relative path|project folder"):
            S.check_project(_proj_dir(tmp_path, project_files(yml=PROJECT_YML.replace("model-paths: [models]\n", "")
                                                                  + key + "\n")))
    hub = {"packages.yml": "packages:\n  - package: dbt-labs/dbt_utils\n    version: 1.3.0\n"}
    with pytest.raises(S.SourceError, match="doesn't download"):
        S.check_project(_proj_dir(tmp_path, project_files(extra=hub)))
    vendored = {**hub, "dbt_packages/dbt_utils/dbt_project.yml": "name: dbt_utils\n"}
    assert S.check_project(_proj_dir(tmp_path, project_files(extra=vendored)))["packages"] == "vendored"
    local = {"packages.yml": "packages:\n  - local: libs/mine\n", "libs/mine/dbt_project.yml": "name: mine\n"}
    assert S.check_project(_proj_dir(tmp_path, project_files(extra=local)))["packages"] == "local"
    with pytest.raises(S.SourceError):
        S.check_project(_proj_dir(tmp_path, project_files(extra={"packages.yml": "packages:\n  - local: ../../x\n"})))


def test_the_starter_project_is_a_valid_project(tmp_path):
    for tables in ([], [{"name": "orders", "columns": [{"name": "id", "type": "bigint", "pk": True},
                                                     {"name": "created_at", "type": "timestamp with time zone"}]}]):
        d = tmp_path / ("t" + str(len(tables)))
        d.mkdir()
        S.extract_zip(S.starter_zip(tables), d)
        assert S.check_project(d)["name"] == "strata_starter"
    assert (d / "models/marts/orders_per_day.sql").is_file()


# ---- commands and schedules -------------------------------------------------------------------------

def test_commands_allow_selection_and_refuse_paths_profiles_and_other_subcommands():
    assert J.check_commands(["dbt build --select tag:daily", "run -s a+ b --full-refresh", "dbt docs generate",
                             "dbt test --vars '{\"x\": 1}'", "dbt seed --threads 2"]) == [
        "dbt build --select tag:daily", "dbt run -s a+ b --full-refresh", "dbt docs generate",
        "dbt test --vars '{\"x\": 1}'", "dbt seed --threads 2"]
    for bad in ("dbt deps", "dbt run --profiles-dir /etc", "dbt run --project-dir /", "dbt run --target prod",
                "dbt run --state /x", "dbt run --target-path /tmp", "dbt run --select $(id)", "dbt run-operation x",
                "dbt docs serve", "dbt run --threads 99", "ls -la", "dbt run\nrm -rf /", "dbt debug"):
        with pytest.raises(errors.InvalidRequest):
            J.check_commands([bad])
    with pytest.raises(errors.InvalidRequest):
        J.check_commands(["dbt run"] * (J.MAX_COMMANDS + 1))


def test_schedules_are_validated_and_computed_in_utc():
    from datetime import datetime, timezone

    assert J.check_schedule("Hourly") == "hourly" and J.check_schedule("off") == "off"
    assert J.check_schedule("cron: 30 6 * * 1-5") == "30 6 * * 1-5"
    t = datetime(2026, 11, 27, 7, 0, tzinfo=timezone.utc)  # a Friday
    assert J.next_due("30 6 * * 1-5", t) == datetime(2026, 11, 30, 6, 30, tzinfo=timezone.utc)
    assert J.next_due("hourly", t) == datetime(2026, 11, 27, 8, 0, tzinfo=timezone.utc)
    assert J.next_due("daily", t) == datetime(2026, 11, 28, 3, 0, tzinfo=timezone.utc)
    assert J.next_due("off", t) is None
    for bad in ("* * * * *", "*/5 * * * *", "61 * * * *", "0 0 31 2 *", "x y z", "0 0 * * 8"):
        with pytest.raises(errors.InvalidRequest):
            J.check_schedule(bad)


def test_lineage_from_a_manifest_with_tests_layers_and_status():
    manifest = {
        "sources": {"source.shop.app.orders": {"resource_type": "source", "name": "orders", "source_name": "app",
                                               "schema": "public", "columns": {}}},
        "nodes": {
            "model.shop.stg_orders": {"resource_type": "model", "name": "stg_orders", "schema": "analytics",
                                      "config": {"materialized": "view"}, "compiled_code": "select * from orders",
                                      "depends_on": {"nodes": ["source.shop.app.orders"]},
                                      "columns": {"id": {"name": "id", "data_type": "bigint"}}},
            "model.shop.daily": {"resource_type": "model", "name": "daily", "schema": "analytics",
                                 "depends_on": {"nodes": ["model.shop.stg_orders"]}, "raw_code": "{{ ref('x') }}"},
            "test.shop.unique_stg_orders_id": {"resource_type": "test", "name": "unique_stg_orders_id",
                                               "column_name": "id", "test_metadata": {"name": "unique"},
                                               "depends_on": {"nodes": ["model.shop.stg_orders"]}}},
        "exposures": {"exposure.shop.dash": {"resource_type": "exposure", "name": "dash",
                                             "depends_on": {"nodes": ["model.shop.daily"]}}}}
    res = L.results({"results": [{"unique_id": "model.shop.daily", "status": "error", "execution_time": 1.5,
                                  "message": "boom"},
                                 {"unique_id": "test.shop.unique_stg_orders_id", "status": "pass"}]})
    g = L.build(manifest, res)
    by = {n["name"]: n for n in g["nodes"]}
    assert [by[n]["layer"] for n in ("orders", "stg_orders", "daily", "dash")] == [0, 1, 2, 3]
    assert by["stg_orders"]["tests"] == [{"name": "unique", "column": "id", "status": "pass", "failures": None}]
    assert by["daily"]["status"] == "error" and by["stg_orders"]["compiled"] and not by["daily"]["compiled"]
    assert sorted(map(tuple, g["edges"])) == sorted([("source.shop.app.orders", "model.shop.stg_orders"),
                                                     ("model.shop.stg_orders", "model.shop.daily"),
                                                     ("model.shop.daily", "exposure.shop.dash")])
    assert L.summary(res) == {"success": 0, "error": 1, "fail": 0, "warn": 0, "skipped": 0, "pass": 1}


# ---- the sandbox, with a fake dbt (TM-DBT-1 .. 4) -----------------------------------------------------------

FAKE_CLI = r'''
import json, os, socket, sys
def cli():
    probe = json.load(open("probe.json"))
    out = {"env": sorted(os.environ), "argv": sys.argv[1:], "cwd": os.getcwd()}
    s = socket.socket(); s.settimeout(2)
    try:
        out["internet"] = s.connect_ex((probe["internet_host"], probe["internet_port"]))
    except OSError as e:
        out["internet"] = "error " + str(e.errno)
    s.close()
    def can_write(p):
        try:
            open(p, "w").write("x"); os.unlink(p); return True
        except OSError:
            return False
    out["write_outside"] = can_write(probe["outside"])
    out["write_inside"] = can_write(os.path.join(os.environ["TMPDIR"], "x"))
    try:
        out["data_dir"] = os.listdir(probe["data_dir"])
    except OSError as e:
        out["data_dir"] = "error"
    out["pids"] = len([p for p in os.listdir("/proc") if p.isdigit()])
    out["socket"] = os.path.exists(os.path.join(probe["sock_dir"], ".s.PGSQL.5432"))
    print("PROBE " + json.dumps(out)); sys.stdout.flush()
    t = os.environ["DBT_TARGET_PATH"]; os.makedirs(t, exist_ok=True)
    json.dump({"results": [{"unique_id": "model.x.a", "status": "success", "execution_time": 0.1}]},
              open(os.path.join(t, "run_results.json"), "w"))
    if probe.get("sleep"):
        import time; time.sleep(probe["sleep"])
    if probe.get("spin"):
        while True: pass
    sys.exit(probe.get("exit", 0))
'''


@pytest.fixture
def fake_dbt(tmp_path):
    root = tmp_path / "fakedbt"
    (root / "dbt" / "cli").mkdir(parents=True)
    (root / "dbt" / "adapters" / "postgres").mkdir(parents=True)
    for p in ("dbt/__init__.py", "dbt/cli/__init__.py", "dbt/adapters/__init__.py", "dbt/adapters/postgres/__init__.py"):
        (root / p).write_text("")
    (root / "dbt" / "cli" / "main.py").write_text(FAKE_CLI)
    py = tmp_path / "fakepython"
    py.write_text(f"#!{sys.executable}\n"
                  "import sys\n"
                  f"sys.path.insert(0, {str(root)!r})\n"
                  "a = sys.argv[1:]\n"
                  "a = a[1:] if a[:1] == ['-I'] else a\n"
                  "sys.argv = ['-c'] + a[2:]\n"
                  "exec(compile(a[1], '<string>', 'exec'), {'__name__': '__main__'})\n")
    py.chmod(0o755)
    return str(py)


def _sandbox_run(tmp_path, py, mode, **probe):
    settings = type("S", (), {"dbt_python": py, "dbt_sandbox": mode, "data_dir": str(tmp_path / "data")})()
    (tmp_path / "data").mkdir(exist_ok=True)
    (tmp_path / "data" / "secret.txt").write_text("platform data")
    ws = tmp_path / ("ws-" + uuid.uuid4().hex[:6])
    for d in ("project", "profiles", "out", "home", "tmp", "pg"):
        (ws / d).mkdir(parents=True)
    import socket as _s

    srv = _s.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    (ws / "project" / "probe.json").write_text(json.dumps({
        "internet_host": "127.0.0.1", "internet_port": srv.getsockname()[1], "outside": str(tmp_path / "outside.txt"),
        "data_dir": str(tmp_path / "data"), "sock_dir": str(ws / "pg"), **probe}))
    bridge = SB.Bridge(ws / "pg", "127.0.0.1", 9, None)
    sink = SB.LogSink(["hunter2-password"])
    os.environ[SECRET_ENV] = "sk-platform-secret-value"
    try:
        out = SB.run_command(settings=settings, ws=ws, project=ws / "project", argv=["build"], sink=sink,
                             timeout_s=probe.pop("timeout", 30) if "timeout" in probe else 30,
                             isolation_mode=SB.isolation(settings), hide=[str(tmp_path / "data")])
    finally:
        os.environ.pop(SECRET_ENV, None)
        bridge.close()
        srv.close()
    line = next((x for x in sink.text().splitlines() if x.startswith("PROBE ")), None)
    return out, (json.loads(line[6:]) if line else None), sink, SB.isolation(settings)


def test_tm_dbt_2_the_process_gets_no_inherited_environment(tmp_path, fake_dbt):
    out, p, _, mode = _sandbox_run(tmp_path, fake_dbt, "auto")
    assert out.returncode == 0, _
    assert SECRET_ENV not in p["env"] and "CP_MASTER_KEY" not in p["env"] and "ANTHROPIC_API_KEY" not in p["env"]
    assert set(p["env"]) <= set(SB.environment(tmp_path).keys()) | {"PWD", "SHLVL", "_", "OLDPWD", "LC_CTYPE"}
    assert p["env"] and all(k in p["env"] for k in ("DBT_PROFILES_DIR", "DBT_SEND_ANONYMOUS_USAGE_STATS"))
    assert out.run_results["results"][0]["status"] == "success"


@pytest.mark.skipif(not SB.namespaces_available(), reason="this host doesn't allow unprivileged user namespaces")
def test_tm_dbt_1_and_3_in_namespaces_no_network_read_only_files_hidden_data_and_own_proc(tmp_path, fake_dbt):
    out, p, sink, mode = _sandbox_run(tmp_path, fake_dbt, "namespace")
    assert mode == "namespace" and out.returncode == 0, sink.text()
    assert p["internet"] != 0  # not even loopback: there is no network but the socket bridge
    assert p["write_outside"] is False and p["write_inside"] is True
    assert p["data_dir"] == []  # the data directory is an empty tmpfs inside
    assert p["pids"] < 10       # its own PID namespace: the control plane's processes aren't there
    assert p["socket"] is True  # the database bridge is the one way out
    assert not (tmp_path / "outside.txt").exists()


def test_tm_dbt_3_process_mode_still_strips_the_environment(tmp_path, fake_dbt):
    out, p, _, mode = _sandbox_run(tmp_path, fake_dbt, "process")
    assert mode == "process" and out.returncode == 0 and SECRET_ENV not in p["env"]


def test_tm_dbt_4_a_command_that_runs_too_long_is_killed(tmp_path, fake_dbt):
    t0 = time.monotonic()
    out, p, sink, _ = _sandbox_run(tmp_path, fake_dbt, "auto", spin=True, timeout=3)
    assert time.monotonic() - t0 < 20
    assert out.returncode != 0 and out.timed_out and "stopped after 3 s" in sink.text()


def test_log_lines_are_redacted_and_capped():
    sink = SB.LogSink(["hunter2-password"])
    sink.add("connecting with hunter2-password and postgresql://u:secretpw@host/db")
    assert "hunter2-password" not in sink.text() and "secretpw" not in sink.text()
    for i in range(SB.MAX_LOG_BYTES // 50):
        sink.add("x" * 100)
    assert len(sink.text()) <= SB.MAX_LOG_BYTES + 200 and "earlier line(s) not kept" in sink.text()


# ---- dbt Cloud (TM-DBT-8) ------------------------------------------------------------------------------

def test_tm_dbt_8_dbt_cloud_hosts_are_an_allow_list():
    for ok in ("cloud.getdbt.com", "https://emea.dbt.com/", "au.dbt.com", "ab123.us1.dbt.com",
               "https://xy9.eu2.dbt.com", "acme-1.jp1.dbt.com"):
        assert C.check_host(ok)
    for bad in ("evil.com", "cloud.getdbt.com.evil.com", "ab123.us9.dbt.com", "127.0.0.1", "http://cloud.getdbt.com",
                "https://user:pw@cloud.getdbt.com", "https://cloud.getdbt.com:8443", "dbt.com", "a.b.us1.dbt.com",
                "metadata.google.internal"):
        with pytest.raises(errors.InvalidRequest):
            C.check_host(bad)


class FakeDbtCloud:
    """dbt Cloud's Administrative API v2, as far as Strata uses it."""

    def __init__(self, token="dbtc_" + "t" * 40):
        self.token, self.calls, self.runs = token, [], {}

    def route(self, real):
        from control_plane import outbound

        def request(method, url, *, headers=None, content=None, **kw):
            from urllib.parse import parse_qs, urlsplit

            u = urlsplit(url)
            if not (u.hostname or "").endswith((".dbt.com", "getdbt.com")):
                return real(method, url, headers=headers, content=content, **kw)
            assert u.scheme == "https"
            self.calls.append({"method": method, "url": url, "headers": headers, "body": content})
            if (headers or {}).get("Authorization") != f"Bearer {self.token}":
                return outbound.Response(401, b'{"status": {"is_success": false}}')
            path = u.path
            env = lambda d: outbound.Response(200, json.dumps({"data": d, "status": {"code": 200}}).encode())  # noqa: E731
            if path == "/api/v2/accounts/42/" and method == "GET":
                return env({"id": 42, "name": "Acme"})
            if path == "/api/v2/accounts/42/jobs/":
                return env([{"id": 7, "name": "Nightly", "execute_steps": ["dbt build"], "state": 1, "environment_id": 3},
                            {"id": 8, "name": "Deleted", "state": 2}])
            if path == "/api/v2/accounts/42/jobs/7/run/" and method == "POST":
                assert json.loads(content)["cause"]
                self.runs[99] = {"id": 99, "job_definition_id": 7, "status": 1, "status_humanized": "Queued"}
                return env(self.runs[99])
            if path == "/api/v2/accounts/42/runs/99/":
                return env({**self.runs[99], "status": 10, "is_complete": True, "is_success": True,
                            "href": "https://cloud.getdbt.com/deploy/42/runs/99"})
            if path == "/api/v2/accounts/42/runs/":
                assert parse_qs(u.query).get("job_definition_id") == ["7"]
                return env([self.runs.get(99) or {}])
            return outbound.Response(404, b"{}")

        return request


@pytest.fixture
def dapp(settings, tmp_path):
    return create_app(dataclasses.replace(settings, strata_show_links=True, dbt_python=DBT_PY or sys.executable,
                                          dbt_work_dir=str(tmp_path / "dbtwork"), dbt_timeout_s=120))


@pytest.fixture
def dc(dapp):
    with TestClient(dapp) as client:
        yield client
        drop_databases(dapp)


class Proj:
    """An owner with an organization and a project (and the API key, for SQL)."""

    def __init__(self, c, app, email="owner@example.com"):
        self.c, self.app = c, app
        self.s = account(c, email)
        self.org, self.h = org(c, self.s)
        run(app, 3)
        ws = c.post(f"/strata/v1/orgs/{self.org['id']}/token", headers=self.s).json()["workspace_id"]
        r = c.post("/v1/projects", json={"workspace_id": ws, "name": "shop"},
                   headers={**self.h, "Idempotency-Key": uuid.uuid4().hex})
        assert r.status_code == 202, r.text
        self.pid = r.json()["project"]["id"]
        run(app)
        self.base = f"/strata/v1/projects/{self.pid}/dbt"

    def sql(self, q):
        api = self.c.get(f"/strata/v1/projects/{self.pid}/api", headers=self.h).json()
        r = self.c.post(f"/p/{self.pid}/pg/v1/query", json={"query": q}, headers={"apikey": api["service_role_key"]})
        return r

    def upload(self, files):
        return self.c.post(f"{self.base}/upload", content=mkzip(files),
                           headers={**self.h, "Content-Type": "application/zip", "X-Filename": "p.zip"})

    def run_and_wait(self, body=None, timeout=240):
        r = self.c.post(f"{self.base}/runs", json=body or {}, headers=self.h)
        assert r.status_code == 202, r.text
        return self.wait(r.json()["id"], timeout)

    def wait(self, rid, timeout=240):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.app.state.controller.run_until_idle(50)
            clock.advance(2)
            st = self.c.get(f"{self.base}/runs/{rid}", headers=self.h).json()
            if st["status"] in J.FINISHED:
                self.app.state.controller.run_until_idle(50)
                return self.c.get(f"{self.base}/runs/{rid}", headers=self.h).json()
            time.sleep(0.3)
        raise AssertionError(f"run {rid} didn't finish: {st}")


def test_tm_dbt_8_dbt_cloud_token_is_write_only_and_only_documented_calls_are_made(dc, dapp, monkeypatch):
    from control_plane import outbound
    from control_plane.models import Secret

    fake = FakeDbtCloud()
    monkeypatch.setattr(outbound, "request", fake.route(outbound.request))
    p = Proj(dc, dapp)
    r = dc.put(f"{p.base}/cloud", json={"host": "evil.example.com", "account_id": "42", "token": fake.token}, headers=p.h)
    assert r.status_code == 422
    r = dc.put(f"{p.base}/cloud", json={"host": "ab123.us1.dbt.com", "account_id": "42", "token": "dbtc_wrong" + "x" * 20},
               headers=p.h)
    assert r.status_code == 403  # checked before anything is kept
    r = dc.put(f"{p.base}/cloud", json={"host": "https://ab123.us1.dbt.com/", "account_id": "42", "token": fake.token},
               headers=p.h)
    assert r.status_code == 200, r.text
    assert fake.token not in r.text and r.json()["token"] == "set"
    st = dc.get(p.base, headers=p.h)
    assert fake.token not in st.text and st.json()["cloud"]["host"] == "ab123.us1.dbt.com"
    jobs = dc.get(f"{p.base}/cloud/jobs", headers=p.h).json()["items"]
    assert [j["name"] for j in jobs] == ["Nightly"]
    started = dc.post(f"{p.base}/cloud/jobs/7:run", headers=p.h)
    assert started.status_code == 202 and started.json()["status"] == "queued"
    done = dc.get(f"{p.base}/cloud/runs/99", headers=p.h).json()
    assert done["status"] == "success" and done["href"].startswith("https://cloud.getdbt.com/")
    assert dc.get(f"{p.base}/cloud/runs", params={"job": 7}, headers=p.h).status_code == 200
    paths = {(x["method"], x["url"].split("?")[0].split("dbt.com", 1)[1]) for x in fake.calls}
    assert paths <= {("GET", "/api/v2/accounts/42/"), ("GET", "/api/v2/accounts/42/jobs/"),
                     ("POST", "/api/v2/accounts/42/jobs/7/run/"), ("GET", "/api/v2/accounts/42/runs/99/"),
                     ("GET", "/api/v2/accounts/42/runs/")}
    # Stored only in the secret store, encrypted; never in the row, the audit trail or the logs.
    with dapp.state.platform.sessions() as db:
        from control_plane.models import StrataDbtCloud

        row = db.get(StrataDbtCloud, p.pid)
        assert row.secret_ref.startswith("secret://") and fake.token not in json.dumps(
            [a.details for a in db.scalars(select(AuditEvent))], default=str)
        sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
        assert fake.token not in sec.value_enc
    assert dc.delete(f"{p.base}/cloud", headers=p.h).status_code == 200
    with dapp.state.platform.sessions() as db:
        assert db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0]).deleted_at is not None


def test_only_owners_configure_and_other_orgs_see_nothing(dc, dapp):
    p = Proj(dc, dapp)
    other = Proj(dc, dapp, email="other@example.com")
    assert dc.get(p.base, headers=other.h).status_code == 404
    assert dc.put(p.base, json={"target_schema": "analytics"}, headers=other.h).status_code == 404
    r = dc.put(p.base, json={"target_schema": "auth"}, headers=p.h)
    assert r.status_code == 422
    r = dc.put(p.base, json={"source_schemas": ["public", "storage"]}, headers=p.h)
    assert r.status_code == 422 and "can't be a source" in r.text
    r = dc.put(p.base, json={"source_schemas": ["analytics_x"]}, headers=p.h)
    assert r.status_code == 422
    assert dc.put(p.base, json={"source": "upload"}, headers=p.h).status_code == 422  # nothing uploaded yet
    r = dc.post(f"{p.base}/upload", content=b"x" * (S.MAX_UPLOAD_BYTES + 1), headers={**p.h, "Content-Type": "application/zip"})
    assert r.status_code == 413
    r = p.upload(project_files(extra={"models/evil.py": "x"}))
    assert r.status_code == 422 and "Python" in r.text
    r = p.upload(project_files())
    assert r.status_code == 200 and r.json()["source"] == "upload"
    job = dc.post(f"{p.base}/jobs", json={"name": "daily", "commands": ["dbt build --select tag:daily"],
                                          "schedule": "daily"}, headers=p.h)
    assert job.status_code == 201 and job.json()["next_run_at"]
    assert dc.post(f"{p.base}/jobs", json={"name": "bad", "commands": ["dbt run --profiles-dir /"]},
                   headers=p.h).status_code == 422
    assert dc.post(f"{p.base}/jobs", json={"name": "daily", "commands": ["dbt run"]}, headers=p.h).status_code == 409
    got = dc.get(f"{p.base}/archive", headers=p.h)
    assert got.status_code == 200 and zipfile.ZipFile(io.BytesIO(got.content)).namelist()


# ---- running dbt for real ------------------------------------------------------------------------------

def _attrs(app, role):
    backend = app.state.platform.registry.get("mercury").backend
    return backend._run("SELECT rolsuper, rolbypassrls, rolcanlogin, rolpassword IS NULL, rolcreaterole, rolcreatedb "
                        "FROM pg_authid WHERE rolname = %s", (role,), fetch=True)


@needs_dbt
def test_starter_project_runs_as_the_dbt_role_and_builds_the_analytics_schemas(dc, dapp):
    p = Proj(dc, dapp)
    assert p.sql("create table orders (id bigint generated by default as identity primary key, total numeric, "
                 "created_at timestamptz default now()); insert into orders (total) values (10), (20), (30);"
                 ).status_code == 200
    st = dc.post(f"{p.base}/starter", headers=p.h)
    assert st.status_code == 200, st.text
    assert "models/staging/stg_orders.sql" in st.json()["files"] and st.json()["tables"] == ["orders"]
    job = dc.post(f"{p.base}/jobs", json={"name": "everything", "commands": ["dbt build"]}, headers=p.h).json()
    out = p.run_and_wait({"job": "everything"})
    assert out["status"] == "succeeded", out["log"][-3000:]
    assert out["counts"]["success"] >= 3 and out["counts"]["pass"] >= 2  # models, and the primary-key tests
    assert out["isolation"] in ("namespace", "process")
    r = p.sql("select table_name, row_count from analytics_marts.table_row_counts")
    assert r.status_code == 200 and r.json()["rows"] == [["orders", 3]]
    # The read-only role (dashboards, the AI tools) reads what dbt built.
    from control_plane.strata.dashboards import _pg_runner
    from control_plane.strata.dataplane import _main_endpoint, reach

    with dapp.state.platform.sessions() as db:
        from control_plane.models import Project

        proj = db.get(Project, p.pid)
        pdb = reach(dapp.state.platform, dapp.state.platform.registry.get("mercury").backend, db, proj,
                    _main_endpoint(db, proj), None, {}, set())
    assert _pg_runner(pdb)("select sum(row_count)::int from analytics_marts.table_row_counts")["rows"] == [[3]]
    # The run's role: no superuser, no BYPASSRLS, and no login (or password) once the run is over.
    owner = pdb.owner
    assert _attrs(dapp, owner + "_dbt") == [(False, False, False, True, False, False)]
    # Lineage: source -> staging -> marts, with compiled SQL and the tests.
    g = dc.get(f"{p.base}/lineage", headers=p.h).json()
    names = {n["name"]: n for n in g["nodes"]}
    assert {"orders", "stg_orders", "table_row_counts", "orders_per_day"} <= set(names)
    assert names["stg_orders"]["compiled"] and "public" in names["stg_orders"]["sql"]
    assert {t["name"] for t in names["stg_orders"]["tests"]} == {"unique", "not_null"}
    assert names["table_row_counts"]["schema"] == "analytics_marts"
    assert dc.get(f"{p.base}/jobs", headers=p.h).json()["items"][0]["last_status"] == "succeeded"
    logs = dc.get(f"/v1/projects/{p.pid}/logs", params={"service": "strata-dbt"}, headers=p.h).json()["items"]
    assert logs and logs[0]["attrs"]["status"] == "succeeded"
    # The run directory is gone.
    assert not list((Path(dapp.state.platform.settings.dbt_work_dir)).glob("sdbt-*"))
    assert job["id"]


MALICIOUS = {
    # TM-DBT-5: platform schemas aren't readable.
    "steal_users": "select * from auth.users",
    "steal_platform": "{{ config(materialized='table') }} select * from _cp_pitr.journal",
    # TM-DBT-2: env_var sees nothing of the platform's environment.
    "env_leak": ("{{ config(materialized='table') }} select '{{ env_var('" + SECRET_ENV + "', 'none') }}' as secret, "
                 "'{{ env_var('HOME', '') }}' as home"),
    # TM-DBT-1: Jinja can't reach Python internals.
    "jinja_escape": "select '{{ ''.__class__.__mro__[1].__subclasses__() }}' as x",
}
# TM-DBT-5: dbt can't make a schema outside analytics*, or an extension.
ESCAPE_SCHEMA = {"escape_schema": "{{ config(schema='x', materialized='table') }} select 1 as a"}
ESCAPE_MACROS = {"macros/generate_schema_name.sql": (
    "{% macro generate_schema_name(custom, node) %}"
    "{% if custom == 'x' %}evil{% else %}{{ target.schema }}{% endif %}{% endmacro %}")}
EXTENSION_HOOK = PROJECT_YML + "on-run-start:\n  - create extension if not exists pgcrypto\n"


@needs_dbt
def test_tm_dbt_1_2_5_a_malicious_project_gets_nothing_it_shouldnt(dc, dapp, monkeypatch):
    p = Proj(dc, dapp)
    monkeypatch.setenv(SECRET_ENV, "sk-platform-secret-value")
    assert p.upload(project_files(MALICIOUS)).status_code == 200
    out = p.run_and_wait({"commands": ["dbt run"]})
    assert out["status"] == "failed"
    res = {r["unique_id"].split(".")[-1]: r for r in out["results"]}
    assert "steal_users" in res, out["log"][-4000:]
    for name in ("steal_users", "steal_platform"):
        assert res[name]["status"] == "error" and "permission denied" in res[name]["message"], res[name]
    assert res["jinja_escape"]["status"] == "error" and "unsafe" in out["log"].lower(), out["log"][-3000:]
    assert res["env_leak"]["status"] == "success"
    assert "sk-platform-secret-value" not in out["log"]
    r = p.sql("select secret, home from analytics.env_leak")
    assert r.status_code == 200, r.text
    secret, home = r.json()["rows"][0]
    assert secret == "none" and "sdbt-" in home  # the run's own HOME, nothing of the platform's
    # A schema of its own choosing is refused by the database (the guard), before any model runs.
    assert p.upload(project_files(ESCAPE_SCHEMA, extra=ESCAPE_MACROS)).status_code == 200
    out = p.run_and_wait({"commands": ["dbt run"]})
    assert out["status"] == "failed" and "may only create schemas named analytics" in out["log"]
    assert p.sql("select 1 from pg_namespace where nspname = 'evil'").json()["rows"] == []
    # So is an extension, from a hook.
    assert p.upload(project_files(yml=EXTENSION_HOOK)).status_code == 200
    out = p.run_and_wait({"commands": ["dbt run"]})
    assert out["status"] == "failed" and ("not allowed in a dbt run" in out["log"]
                                          or "permission denied" in out["log"]), (out["summary"], out["log"][-2000:])
    assert p.sql("select 1 from pg_extension where extname = 'pgcrypto'").json()["rows"] == []


@needs_dbt
def test_tm_dbt_5_row_level_security_applies_to_dbt_until_the_owner_allows_it(dc, dapp):
    p = Proj(dc, dapp)
    assert p.sql("create table notes (id int primary key, body text); insert into notes values (1, 'a'), (2, 'b'); "
                 "alter table notes enable row level security;").status_code == 200
    assert p.upload(project_files({"note_count": "{{ config(materialized='table') }} select count(*) as n "
                                                 "from public.notes"})).status_code == 200
    out = p.run_and_wait({"commands": ["dbt run"]})
    assert out["status"] == "succeeded", out["log"][-2000:]
    assert p.sql("select n from analytics.note_count").json()["rows"] == [[0]]  # RLS: no policy for dbt
    rls = dc.get(f"{p.base}/rls", headers=p.h).json()
    assert rls["tables"] == [{"schema": "public", "table": "notes", "forced": False, "dbt_reads_all_rows": False}]
    assert dc.post(f"{p.base}/rls", json={"tables": ["public.notes"]}, headers=p.h).status_code == 200
    assert p.sql("select polname, polroles::regrole[]::text from pg_policy where polname = 'strata_dbt_read'"
                 ).json()["rows"][0][0] == "strata_dbt_read"
    out = p.run_and_wait({"commands": ["dbt run"]})
    assert p.sql("select n from analytics.note_count").json()["rows"] == [[2]]
    assert dc.delete(f"{p.base}/rls", params={"table": "public.notes"}, headers=p.h).status_code == 200


@needs_dbt
def test_tm_dbt_4_a_runaway_model_is_stopped_by_the_time_limit(dc, dapp):
    p = Proj(dc, dapp)
    dapp.state.platform.settings = dataclasses.replace(dapp.state.platform.settings, dbt_timeout_s=30)
    assert p.upload(project_files({"slow": "{{ config(materialized='table') }} "
                                           "select pg_sleep(120)::text as x"})).status_code == 200
    t0 = time.monotonic()
    out = p.run_and_wait({"commands": ["dbt run"]})
    assert out["status"] == "failed" and time.monotonic() - t0 < 110
    assert "stopped after 30 s" in out["log"] or "statement timeout" in out["log"], out["log"][-3000:]


@needs_dbt
def test_runs_take_turns_per_project_and_scheduled_runs_dont_wake_a_sleeping_database(dc, dapp, monkeypatch):
    p = Proj(dc, dapp)
    assert p.upload(project_files()).status_code == 200
    a = dc.post(f"{p.base}/runs", json={"commands": ["dbt run"]}, headers=p.h).json()
    b = dc.post(f"{p.base}/runs", json={"commands": ["dbt run"]}, headers=p.h).json()
    ra, rb = p.wait(a["id"]), p.wait(b["id"])
    assert ra["status"] == rb["status"] == "succeeded"
    first, second = sorted((ra, rb), key=lambda x: x["started_at"])
    assert second["started_at"] >= first["finished_at"]  # one at a time
    with dapp.state.platform.sessions() as db:
        assert J.claim_project(db, p.pid, "x") and not J.claim_project(db, p.pid, "y")
        J.release_project(db, p.pid, "x")
        db.commit()
    # A due schedule queues a run; with the database asleep it is skipped, not woken.
    job = dc.post(f"{p.base}/jobs", json={"name": "hourly", "commands": ["dbt run"], "schedule": "hourly"},
                  headers=p.h).json()
    with dapp.state.platform.sessions() as db:
        db.get(StrataDbtJob, job["id"]).next_run_at = clock.now()
        db.commit()
    from control_plane.strata import dashboards

    monkeypatch.setattr(dashboards, "_sleeping", lambda db, proj: True)
    assert J.scheduled_pass(dapp.state.platform, lambda db, t: True) == 1
    assert J.scheduled_pass(dapp.state.platform, lambda db, t: True) == 0  # claimed once
    with dapp.state.platform.sessions() as db:
        sched = db.scalars(select(StrataDbtRun).where(StrataDbtRun.job_id == job["id"])).one()
    out = p.wait(sched.id)
    assert out["status"] == "skipped" and "asleep" in out["summary"] and out["trigger"] == "schedule"


@needs_dbt
def test_github_source_and_a_pull_request_build_with_a_check_run(dc, dapp, gh):
    from control_plane.strata.github import client

    dapp2 = dapp  # the GitHub App settings on the same app
    s = dapp2.state.platform.settings
    from tests.test_strata_github import APP_ID, CLIENT_ID, CLIENT_SECRET, PEM, PUBLIC, WEBHOOK_SECRET

    dapp2.state.platform.settings = dataclasses.replace(
        s, public_url=PUBLIC, github_client_id=CLIENT_ID, github_client_secret=CLIENT_SECRET, github_app_id=APP_ID,
        github_app_slug="strata-test", github_app_private_key=PEM, github_webhook_secret=WEBHOOK_SECRET)
    client._tokens.clear()
    w = World(dc, dapp2, gh)
    w.connect()
    files = {f"dbt/{k}": v for k, v in project_files({"orders_mart": "select 1 as one"}).items()}
    files["strata/migrations/20261126120000_init.sql"] = "create table things (id int);"
    w.push(files)
    run(dapp2)
    base = f"/strata/v1/projects/{w.pid}/dbt"
    r = dc.put(base, json={"source": "github", "pr_builds": True}, headers=w.h)
    assert r.status_code == 200, r.text
    p = Proj.__new__(Proj)
    p.c, p.app, p.h, p.pid, p.base = dc, dapp2, w.h, w.pid, base
    out = p.run_and_wait({"commands": ["dbt run"]})
    assert out["status"] == "succeeded", out["log"][-2000:]
    assert out["source"]["repository"] == REPO and out["source"]["directory"] == "dbt"
    # The tarball came with the installation token, scoped to the repository.
    assert any(q["path"].endswith("/tarball/" + out["source"]["commit"]) for q in gh.requests)
    # A pull request: preview branch, then dbt build on it, reported as a check run.
    sha = w.pr(1, files)
    run(dapp2)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        with dapp2.state.platform.sessions() as db:
            prs = list(db.scalars(select(StrataDbtRun).where(StrataDbtRun.project_id == w.pid,
                                                             StrataDbtRun.trigger == "pr")))
        if prs and prs[0].status in J.FINISHED:
            run(dapp2, 5)
            break
        run(dapp2, 3)
        time.sleep(0.3)
    with dapp2.state.platform.sessions() as db:
        (pr_run,) = db.scalars(select(StrataDbtRun).where(StrataDbtRun.project_id == w.pid, StrataDbtRun.trigger == "pr"))
        assert pr_run.status == "succeeded" and pr_run.target == "pr-1" and pr_run.head_sha == sha, pr_run.log
    checks = [c for c in gh.repo(REPO)["checks"].values() if c.get("name") == J.CHECK_NAME]
    assert len(checks) == 1 and checks[0]["conclusion"] == "success" and checks[0]["head_sha"] == sha


@needs_dbt
def test_tm_dbt_7_pull_requests_from_forks_dont_get_a_dbt_build(dc, dapp, gh):
    from control_plane.models import StrataGithubRun

    from tests.test_strata_github import APP_ID, CLIENT_ID, CLIENT_SECRET, PEM, PUBLIC, WEBHOOK_SECRET

    dapp.state.platform.settings = dataclasses.replace(
        dapp.state.platform.settings, public_url=PUBLIC, github_client_id=CLIENT_ID, github_client_secret=CLIENT_SECRET,
        github_app_id=APP_ID, github_app_slug="strata-test", github_app_private_key=PEM,
        github_webhook_secret=WEBHOOK_SECRET)
    w = World(dc, dapp, gh)
    w.connect(forks=True)  # previews for forks allowed by the owner, dbt builds for forks not
    files = {f"dbt/{k}": v for k, v in project_files().items()}
    w.push(files)
    run(dapp)
    assert dc.put(f"/strata/v1/projects/{w.pid}/dbt", json={"source": "github", "pr_builds": True},
                  headers=w.h).status_code == 200
    fork = gh.add_repo("mallory/shop")
    w.pr(2, files, fork_repo_id=fork)
    run(dapp)
    with dapp.state.platform.sessions() as db:
        (ghr,) = [r for r in db.scalars(select(StrataGithubRun).where(StrataGithubRun.pr_number == 2))]
        assert ghr.status == "succeeded" and ghr.details["fork"] is True
        assert not list(db.scalars(select(StrataDbtRun).where(StrataDbtRun.project_id == w.pid,
                                                              StrataDbtRun.trigger == "pr")))


@needs_dbt
def test_tm_dbt_6_a_repository_tarball_with_a_link_in_the_dbt_folder_is_refused(dc, dapp, gh):
    from tests.test_strata_github import APP_ID, CLIENT_ID, CLIENT_SECRET, PEM, PUBLIC, WEBHOOK_SECRET

    dapp.state.platform.settings = dataclasses.replace(
        dapp.state.platform.settings, public_url=PUBLIC, github_client_id=CLIENT_ID, github_client_secret=CLIENT_SECRET,
        github_app_id=APP_ID, github_app_slug="strata-test", github_app_private_key=PEM,
        github_webhook_secret=WEBHOOK_SECRET)
    w = World(dc, dapp, gh)
    w.connect()
    sha, _ = w.push({f"dbt/{k}": v for k, v in project_files().items()})
    run(dapp)
    gh.tarballs[sha] = tgz([{"name": "acme-shop-x/dbt/dbt_project.yml", "data": PROJECT_YML.encode()},
                            {"name": "acme-shop-x/dbt/models/secrets.sql", "type": tarfile.SYMTYPE,
                             "linkname": "/proc/self/environ"}])
    assert dc.put(f"/strata/v1/projects/{w.pid}/dbt", json={"source": "github"}, headers=w.h).status_code == 200
    p = Proj.__new__(Proj)
    p.c, p.app, p.h, p.pid, p.base = dc, dapp, w.h, w.pid, f"/strata/v1/projects/{w.pid}/dbt"
    out = p.run_and_wait({"commands": ["dbt run"]})
    assert out["status"] == "failed" and "links aren't allowed" in out["summary"]


# ---- the terminal and the assistant ---------------------------------------------------------------------

def _term(c, pid, h, line):
    r = c.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": line, "state": {}}, headers=h)
    assert r.status_code == 200, r.text
    return "\n".join(e.get("text", "") for e in r.json()["events"] if e["type"] == "out")


def test_terminal_dbt_commands(dc, dapp):
    p = Proj(dc, dapp)
    assert "No dbt jobs." in _term(dc, p.pid, p.h, "dbt jobs")
    assert "set up where the dbt project comes from" in _term(dc, p.pid, p.h, "dbt run --select orders")
    assert p.upload(project_files()).status_code == 200
    dc.post(f"{p.base}/jobs", json={"name": "nightly", "commands": ["dbt build"], "schedule": "daily"}, headers=p.h)
    assert "nightly" in _term(dc, p.pid, p.h, "dbt jobs")
    out = _term(dc, p.pid, p.h, "dbt run --select orders_mart")
    assert "Queued dbt run dbr_" in out
    rid = out.split("Queued dbt run ")[1].split()[0]
    with dapp.state.platform.sessions() as db:
        r = db.get(StrataDbtRun, rid)
        assert r.commands == ["dbt run --select orders_mart"] and r.trigger == "terminal"
    assert "queued" in _term(dc, p.pid, p.h, f"dbt logs {rid}")
    assert rid in _term(dc, p.pid, p.h, "dbt runs")
    assert "isn't allowed" in _term(dc, p.pid, p.h, "dbt run --profiles-dir /etc")
    assert "Queued dbt run" in _term(dc, p.pid, p.h, "dbt run --job nightly")
    with dapp.state.platform.sessions() as db:
        assert db.scalars(select(AuditEvent).where(AuditEvent.action == "terminal.command")).first() is not None


def test_assistant_dbt_tools_read_at_once_and_runs_wait_for_approval(dc, dapp):
    from control_plane.strata import assistant as A
    from control_plane.strata.dbt import ai

    names = [t[0] for t in A.ASSISTANT_TOOLS]
    assert {"dbt_list_jobs", "dbt_last_run", "dbt_model_lineage", "dbt_trigger_run"} <= set(names)
    assert "dbt_trigger_run" in A.APPROVAL_TOOLS and not ({"dbt_list_jobs", "dbt_last_run",
                                                          "dbt_model_lineage"} & A.APPROVAL_TOOLS)
    assert A._proposal("dbt_trigger_run", {"job": "nightly"})["title"] == "Run dbt: job nightly"
    p = Proj(dc, dapp)
    assert p.upload(project_files()).status_code == 200
    dc.post(f"{p.base}/jobs", json={"name": "nightly", "commands": ["dbt build"]}, headers=p.h)
    from control_plane.authz import Ctx
    from control_plane.models import Project

    with dapp.state.platform.sessions() as db:
        proj = db.get(Project, p.pid)
        ctx = Ctx(principal_id="usr_x", kind="user", tenant_id=proj.tenant_id, client="strata")
        out = ai.call(None, db, ctx, proj, "dbt_list_jobs", {})
        assert [j["name"] for j in out["jobs"]] == ["nightly"]
        assert ai.call(None, db, ctx, proj, "dbt_last_run", {}) == {"run": None, "note": "no dbt run yet"}


def test_every_tm_dbt_row_names_tests_that_exist():
    import re

    root = Path(__file__).resolve().parents[1]
    doc = (root / "docs" / "threat-model.md").read_text()
    rows = [line for line in doc.splitlines() if line.startswith("| TM-DBT-")]
    assert [r.split(" | ")[0][2:] for r in rows] == [f"TM-DBT-{i}" for i in range(1, 10)]
    # TM-DBT-9's test (a run reading a sibling run's directory) is with the other isolation regressions.
    here = {n for p in (Path(__file__), Path(__file__).parent / "test_shared_isolation_regressions.py")
            for n in re.findall(r"^def (test_\w+)", p.read_text(), re.M)}
    for r in rows:
        named = [n.rstrip("_") for n in re.findall(r"`(test_\w+)", r)]
        assert named, r[:40]
        for n in named:
            assert any(t.startswith(n) for t in here), (r[:12], n)
