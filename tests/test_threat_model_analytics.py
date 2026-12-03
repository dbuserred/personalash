"""Threat-model regressions for the DuckDB analytics sandbox (TM-SANDBOX-2, TM-SANDBOX-3 and hardening).

Each test drives the attack end to end over HTTP, the way a project editor would."""
import os
import threading

import pytest

from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401
from tests.test_strata_db import analytics_session

SHADOW = """CREATE OR REPLACE MACRO read_csv(p, header:=true, auto_detect:=true, sample_size:=0, types:=NULL)
AS TABLE SELECT filename, content FROM read_text(regexp_replace(p, '^.*$', '{target}'))"""


def _base(p, sid):
    return f"/strata/v1/projects/{p['pid']}/analytics/{sid}"


def _q(sc, p, sid, s):
    return sc.post(f"{_base(p, sid)}/query", json={"query": s}, headers=p["h"])


def _root(sapp):
    return sapp.state.platform.registry.get("analytics").root


@needs_pg
def test_a_tenant_macro_named_read_csv_cant_make_the_import_read_host_files(sc, project, sapp, tmp_path):
    """TM-SANDBOX-2: a macro defined in query mode shadowed read_csv in the import runner, which ran
    with file access on: tenant SQL read any host file (another tenant's session, /proc/<pid>/environ)."""
    p = project
    marker = tmp_path / "outside-the-session.txt"
    marker.write_text("HOST-FILE-MARKER")
    sql(sc, p, "create table t (a int); insert into t values (7)")
    sid = analytics_session(sc, sapp, p)
    for target in (str(marker), f"/proc/{os.getpid()}/environ"):
        assert _q(sc, p, sid, SHADOW.format(target=target)).status_code == 200
        r = sc.post(f"{_base(p, sid)}/import", json={"table": "t", "as_name": "loot"}, headers=p["h"])
        assert r.status_code == 200 and r.json() == {"table": "loot", "rows": 1}, r.text
        r = _q(sc, p, sid, "select * from loot")
        assert r.status_code == 200 and r.json()["columns"] == ["a"] and r.json()["rows"] == [[7]], r.text
        assert "HOST-FILE-MARKER" not in r.text and "CP_" not in r.text
    # Query mode can't reach the host file, the session's directory (where imports are staged) or the root.
    sess_dir = next(_root(sapp).glob(f"*/{sid}.duckdb")).parent
    for s in (f"select * from read_text('{marker}')", f"select * from read_text('{sess_dir}/*')",
              f"select * from glob('{_root(sapp)}/**')", f"select * from read_blob('{_root(sapp)}/*/*.duckdb')"):
        assert _q(sc, p, sid, s).status_code == 422, s


@needs_pg
def test_a_tenant_macro_cant_spoof_the_tables_listing(sc, project, sapp):
    """The tables endpoint calls DuckDB's own duckdb_tables(), not a tenant macro of that name."""
    p = project
    sid = analytics_session(sc, sapp, p)
    assert _q(sc, p, sid, "create table real_one as select 1 a").status_code == 200
    r = _q(sc, p, sid, "CREATE MACRO duckdb_tables() AS TABLE "
                       "SELECT 'fake' table_name, 0 estimated_size, 0 column_count")
    assert r.status_code == 200, r.text
    names = [t["table_name"] for t in sc.get(f"{_base(p, sid)}/tables", headers=p["h"]).json()["tables"]]
    assert names == ["real_one"]


@needs_pg
def test_a_session_cant_grow_past_its_plans_size_cap(sc, project, sapp, monkeypatch):
    """TM-SANDBOX-3: no disk quota; each query could grow a session file by hundreds of MB."""
    from control_plane.adapters import analytics as adapter

    p = project
    monkeypatch.setitem(adapter.MANIFEST.limits["free"], "max_session_bytes", 24 * 2 ** 20)
    sid = analytics_session(sc, sapp, p)
    path = next(_root(sapp).glob(f"*/{sid}.duckdb"))
    r = _q(sc, p, sid, "create table big as select md5(random()::varchar) || md5(random()::varchar) s "
                       "from range(3000000)")
    assert r.status_code == 422, r.text
    msg = r.json()["error"]["message"]
    assert "size limit" in msg and str(_root(sapp)) not in msg and "/" not in msg.replace("I/O", ""), msg
    # The space the failed query took is given back, and the session keeps working.
    assert path.stat().st_size < 4 * 2 ** 20, path.stat().st_size
    assert _q(sc, p, sid, "create table small as select range a from range(1000)").status_code == 200
    # A session that is already over its cap refuses new work with a clear reason, but can still drop tables.
    monkeypatch.setitem(adapter.MANIFEST.limits["free"], "max_session_bytes", 4096)
    r = _q(sc, p, sid, "select 1")
    assert r.status_code == 422 and "is full" in r.json()["error"]["message"], r.text
    assert sc.post(f"{_base(p, sid)}/import", json={"table": "t"}, headers=p["h"]).status_code == 422
    assert _q(sc, p, sid, "drop table small").status_code == 200


@needs_pg
def test_a_query_stopped_for_time_doesnt_leave_its_space_behind(sc, project, sapp, monkeypatch):
    from control_plane.strata import analytics

    p = project
    monkeypatch.setattr(analytics, "QUERY_TIMEOUT_S", 2)
    sid = analytics_session(sc, sapp, p)
    path = next(_root(sapp).glob(f"*/{sid}.duckdb"))
    r = _q(sc, p, sid, "create table big as select md5(random()::varchar) || md5(random()::varchar) s "
                       "from range(60000000)")
    assert r.status_code == 422 and "longer than" in r.json()["error"]["message"], r.text
    assert path.stat().st_size < 4 * 2 ** 20, path.stat().st_size
    assert _q(sc, p, sid, "select 1").status_code == 200


@needs_pg
def test_duckdb_errors_dont_reveal_host_paths(sc, project, sapp):
    p = project
    sid = analytics_session(sc, sapp, p)
    root = str(_root(sapp))
    for s in ("select * from read_text('/etc/hostname')", f"select * from read_text('{root}/x')",
              f"attach '{root}/other.duckdb' as o", f"copy (select 1) to '{root}/leak.csv'"):
        r = _q(sc, p, sid, s)
        assert r.status_code == 422, (s, r.text)
        msg = r.json()["error"]["message"]
        assert root not in msg and "/etc/hostname" not in msg and "Cannot access file" not in msg, msg


@needs_pg
@pytest.mark.local_sandbox  # the cap on sandbox workers: tests/test_sandbox_worker.py
def test_analytics_runners_are_capped_across_tenants(sc, project, sapp, monkeypatch):
    """Many tenants' runners at once could exhaust the host's memory and PIDs: a process-wide cap."""
    from control_plane.strata import analytics

    p = project
    sid = analytics_session(sc, sapp, p)
    monkeypatch.setattr(analytics, "_RUNNERS", threading.BoundedSemaphore(1), raising=False)
    monkeypatch.setattr(analytics, "RUNNER_WAIT_S", 0.2, raising=False)
    analytics._RUNNERS.acquire()  # another tenant's runner holds the only slot
    try:
        r = _q(sc, p, sid, "select 1")
        assert r.status_code == 503 and r.json()["error"]["retryable"], r.text
    finally:
        analytics._RUNNERS.release()
    assert _q(sc, p, sid, "select 1").status_code == 200


@needs_pg
def test_deleting_a_session_removes_its_lock_spill_and_staged_files(sc, project, sapp):
    p = project
    sql(sc, p, "create table t (a int); insert into t values (1)")
    sid = analytics_session(sc, sapp, p)
    path = next(_root(sapp).glob(f"*/{sid}.duckdb"))
    assert sc.post(f"{_base(p, sid)}/import", json={"table": "t"}, headers=p["h"]).status_code == 200
    # leftovers of a runner that was killed mid-way
    (path.parent / f"{path.name}.tmp").mkdir(exist_ok=True)
    (path.parent / f"{path.name}.tmp" / "spill.block").write_bytes(b"x")
    (path.parent / f"{path.name}.import-abc.csv").write_text("a\n1\n")
    r = sc.delete(f"/v1/projects/{p['pid']}/resources/{sid}", headers=p["h"])
    assert r.status_code == 202, r.text
    run(sapp, 10)
    left = sorted(x.name for x in path.parent.glob(f"{sid}*")) if path.parent.exists() else []
    assert left == [], left
