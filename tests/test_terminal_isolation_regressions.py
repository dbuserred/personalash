"""Data-plane isolation regressions for the developer terminal (control_plane/strata/terminal/): it runs no
shell command on the host, reads no host file, reads none of the server's environment variables, and can't
address another project, not even a sibling project of the same person (one test per command that takes a
target). Each command's target is one encoded path segment, and Session.api refuses any path that leaves the
terminal's own project."""
import json
import uuid

import pytest

from tests.isolation_helpers import describe, drop_all_branch_databases, endpoint_credentials, sql_ok, tenant_project
from tests.test_strata import run
from tests.test_strata_dbt import mkzip, project_files
from tests.test_strata_terminal import _limits, needs_pg, proj, tapp, tc, term  # noqa: F401  (fixtures)

ENV_MARKERS = {"AWS_SECRET_ACCESS_KEY": "iso-term-aws-secret-9d1e", "CP_ISO_PLATFORM_SECRET": "iso-term-cp-secret-4b2c"}


@pytest.fixture
def settings(settings, tmp_path):
    """A store file, not an in-memory one: the victim's dbt run is worked on by a background thread, and
    one in-memory SQLite connection shared across threads races (test_threat_model_dataplane does the same)."""
    import dataclasses

    from tests.conftest import DATABASE_URL

    return settings if DATABASE_URL else dataclasses.replace(settings, database_url=f"sqlite:///{tmp_path}/cp.db")


def _me(tc, proj):  # noqa: F811
    return describe(tc, proj["pid"], proj["h"])


@pytest.fixture
def victim(tc, tapp):  # noqa: F811
    """Another organization's project, with something to find under every kind of target."""
    v = tenant_project(tc, tapp, "victim@example.com", "Victim Corp")
    pid, h = v["pid"], v["h"]
    sql_ok(tc, v, "create table loot (v text); insert into loot values ('ISO-VICTIM-ROW')")
    # storage
    b = v["base"]
    assert tc.post(f"{b}/storage/v1/bucket", json={"name": "vault"}, headers=v["service"]).status_code == 201
    assert tc.post(f"{b}/storage/v1/object/vault/k.txt", content=b"ISO-VICTIM-FILE",
                   headers={**v["service"], "Content-Type": "text/plain"}).status_code == 200
    # a terminal script and variable
    assert tc.put(f"/strata/v1/projects/{pid}/terminal/scripts/secret-script", json={"body": "echo ISO-VICTIM-SCRIPT"},
                  headers=h).status_code == 200
    assert tc.put(f"/strata/v1/projects/{pid}/terminal/variables/ISO_VAR", json={"value": "isovictimvar"},
                  headers=h).status_code == 200
    # a dashboard
    r = tc.post(f"/strata/v1/projects/{pid}/dashboards", headers=h,
                json={"title": "Victim board", "widgets": [{"title": "w", "query": "select v from loot"}]})
    assert r.status_code == 201, r.text
    v["dashboard"] = r.json()["id"]
    # a dbt run (it fails without dbt; only its id and log matter)
    up = tc.post(f"/strata/v1/projects/{pid}/dbt/upload", content=mkzip(project_files()),
                 headers={**h, "Content-Type": "application/zip", "X-Filename": "p.zip"})
    assert up.status_code == 200, up.text
    r = tc.post(f"/strata/v1/projects/{pid}/dbt/runs", json={"commands": ["dbt run"]}, headers=h)
    assert r.status_code == 202, r.text
    v["dbt_run"] = r.json()["id"]
    # a branch with a read-write endpoint
    j = term(tc, pid, h, "branch create secretbr --no-wait")
    assert j["ok"], j["text"]
    run(tapp)
    items = tc.get(f"/v1/projects/{pid}/resources", headers=h).json()["items"]
    br = next(r for r in items if r["kind"] == "branch" and r["name"] == "secretbr")
    r = tc.post(f"/v1/projects/{pid}/resources", headers=h, json={
        "service": "mercury", "kind": "endpoint", "name": "secretbr-rw", "parent_id": br["id"],
        "spec": {"mode": "read_write", "min_cu": 0, "max_cu": 1, "suspend_when_idle": True}})
    assert r.status_code == 202, r.text
    run(tapp)
    v["branch_id"] = br["id"]
    v["database"] = endpoint_credentials(tc, v)["database"]
    yield v
    drop_all_branch_databases(tapp)


VICTIM_MARKERS = ("ISO-VICTIM-ROW", "ISO-VICTIM-FILE", "ISO-VICTIM-SCRIPT", "isovictimvar", "Victim board")


def _clean(j, *extra):
    for m in VICTIM_MARKERS + extra:
        assert m not in j["text"] and m not in json.dumps(j["events"]), (m, j["text"])


def _refused(j, *extra):
    assert not j["ok"], j["text"]
    _clean(j, *extra)


# ---- no shell, no host files, no server environment ------------------------------------------------------

@needs_pg
def test_g3_no_line_reaches_a_shell_or_subprocess(tc, tapp, proj, monkeypatch):  # noqa: F811
    import os
    import subprocess

    calls = []

    def boom(*a, **k):
        calls.append(a)
        raise AssertionError("a subprocess was started")

    for name in ("Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"):
        monkeypatch.setattr(subprocess, name, boom)
    for name in ("system", "popen", "execv", "execve", "execvp", "execvpe", "spawnv", "spawnve", "posix_spawn",
                 "posix_spawnp", "fork"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, boom)
    pid, h = proj["pid"], proj["h"]
    for line in ["id", "!id", "sh -c id", "/bin/sh -c id", "bash -c id", "python -c 'print(1)'", "exec id",
                 "echo $(id) `id` ; id && id || id | id > /tmp/x", "\\! id", "sql \\! id", "sql \\copy x to program 'id'",
                 "env -i id", "run --file", "help $(id)", "describe $(id)", "storage ls ;id",
                 "logs --source $(id)", "branch use `id`", "dbt run --profiles-dir /etc", "dbt debug",
                 "dbt run --vars '{x: 1}' ; id", "aws sts get-caller-identity --region $(id)", "functions invoke $(id)"]:
        j = term(tc, pid, h, line)
        assert "uid=" not in j["text"] and "gid=" not in j["text"], (line, j["text"])
    assert not calls, calls


@needs_pg
@pytest.mark.parametrize("stmt", [
    "select pg_read_file('/etc/hostname')", "select pg_read_binary_file('/proc/self/environ')",
    "select * from pg_ls_dir('/')", "select lo_import('/etc/passwd')",
    "create temp table h (t text); copy h from '/etc/passwd'; select * from h",
    "copy (select 1) to '/tmp/iso-term-leak.txt'", "copy (select 1) to program 'id'",
    "create temp table h2 (t text); copy h2 from program 'cat /etc/passwd'; select * from h2",
    "select current_setting('data_directory')", "select current_setting('config_file')",
    "select * from pg_hba_file_rules", "select * from pg_file_settings", "create extension file_fdw",
    "create extension adminpack", "select pg_stat_file('/etc/passwd')"])
def test_g3_sql_cannot_read_or_write_host_files(tc, tapp, proj, stmt):  # noqa: F811
    j = term(tc, proj["pid"], proj["h"], f"sql {stmt}")
    assert not j["ok"] and ("permission denied" in j["text"] or "must be superuser" in j["text"]
                            or "not available" in j["text"] or "is not allowed" in j["text"]), j["text"]
    assert "root:x:" not in j["text"]
    import os

    assert not os.path.exists("/tmp/iso-term-leak.txt")


@needs_pg
def test_g3_terminal_cannot_read_the_servers_environment(tc, tapp, proj, monkeypatch):  # noqa: F811
    from tests.test_strata_db import analytics_session

    for k, v in ENV_MARKERS.items():
        monkeypatch.setenv(k, v)
    pid, h = proj["pid"], proj["h"]
    analytics_session(tc, tapp, {"pid": pid, "h": h})
    script = "set +e\necho ${AWS_SECRET_ACCESS_KEY}\necho ${CP_ISO_PLATFORM_SECRET}\necho ${HOME}\nenv\n"
    file = {"name": "s.sh", "b64": __import__("base64").b64encode(script.encode()).decode()}
    lines = ["env", "echo ${AWS_SECRET_ACCESS_KEY}", "echo $AWS_SECRET_ACCESS_KEY", "var ls", "whoami", "project",
             "aws status", "functions list", "teradata env list", "tdmcp tools", "keys", "history", "ops", "logs",
             "analytics sql select getenv('AWS_SECRET_ACCESS_KEY') as v",
             "analytics sql select * from read_text('/proc/self/environ')",
             "sql select current_setting('server_version')", "run AWS_SECRET_ACCESS_KEY=x"]
    outs = [term(tc, pid, h, line) for line in lines]
    outs.append(term(tc, pid, h, "run --file", file=file))
    for line, j in zip(lines + ["run --file"], outs):
        for v in ENV_MARKERS.values():
            assert v not in j["text"] and v not in json.dumps(j["events"]), (line, j["text"])


# ---- another project: one test per command that takes a target ---------------------------------------------

@needs_pg
def test_g3_branch_commands_cannot_target_another_projects_branch(tc, tapp, proj, victim):  # noqa: F811
    pid, h = proj["pid"], proj["h"]
    for line in ("branch use secretbr", f"branch use {victim['branch_id']}", f"branch use {victim['database']}",
                 "branch delete secretbr --yes", f"branch delete {victim['branch_id']} --yes",
                 "branch create stolen --from secretbr --no-wait"):
        _refused(term(tc, pid, h, line))
    # The branch carried in the POST transport's state can't name it either.
    for b in ("secretbr", victim["branch_id"], victim["database"], f"../{victim['pid']}"):
        _refused(term(tc, pid, h, "sql select current_database(), v from loot", state={"branch": b}))
    items = tc.get(f"/v1/projects/{victim['pid']}/resources", headers=victim["h"]).json()["items"]
    assert any(r["kind"] == "branch" and r["name"] == "secretbr" and r["state"] != "deleted" for r in items)


@needs_pg
def test_g3_sql_runs_only_on_the_terminals_own_project(tc, tapp, proj, victim):  # noqa: F811
    pid, h = proj["pid"], proj["h"]
    me = _me(tc, proj)
    own = endpoint_credentials(tc, me)["database"]
    for _ in range(10):
        j = term(tc, pid, h, "sql select current_database()")
        if "waking up" not in j["text"]:
            break
        run(tapp, 3)
    assert j["ok"] and own in j["text"] and victim["database"] not in j["text"], j["text"]
    for line in (f"sql select * from \"{victim['database']}\".public.loot", "sql select v from loot",
                 f"sql \\c {victim['database']}",
                 f"sql select * from dblink('dbname={victim['database']}', 'select v from loot') as t(v text)",
                 "sql create extension dblink", "sql create extension postgres_fdw"):
        _refused(term(tc, pid, h, line))
    # (No flag names another ref: "--ref x ..." is just an SQL comment, run on the own project.)
    _clean(term(tc, pid, h, f"sql --ref {victim['pid']} select v from loot"))


@needs_pg
def test_g3_rest_cannot_address_another_project(tc, tapp, proj, victim):  # noqa: F811
    pid, h, vp = proj["pid"], proj["h"], victim["pid"]
    for path in (f"http://testserver/p/{vp}/rest/v1/loot", f"https://testserver/p/{vp}/rest/v1/loot",
                 f"//testserver/p/{vp}/rest/v1/loot", f"/../../{vp}/rest/v1/loot", f"/%2e%2e/%2e%2e/{vp}/rest/v1/loot",
                 f"/..%2f..%2f{vp}%2frest%2fv1%2floot", f"/loot/../../../{vp}/rest/v1/loot",
                 f"\\\\testserver\\p\\{vp}\\rest\\v1\\loot", f"/loot?select=*&@testserver/p/{vp}/rest/v1/loot",
                 f"http:/p/{vp}/rest/v1/loot", f"/./../{vp}/rest/v1/loot"):
        for anon in ("", " --anon"):
            _refused(term(tc, pid, h, f"rest get {path}{anon}"))
    j = term(tc, pid, h, f"rest post http://testserver/p/{vp}/rest/v1/loot {{\"v\": \"x\"}}")
    _refused(j)
    assert sql_ok(tc, victim, "select count(*) from loot")["rows"] == [[1]]


@needs_pg
def test_g3_storage_cannot_reach_another_projects_bucket(tc, tapp, proj, victim):  # noqa: F811
    pid, h, vp = proj["pid"], proj["h"], victim["pid"]
    for line in ("storage ls vault", "storage get vault/k.txt", f"storage ls ../../../../p/{vp}/storage/v1/bucket",
                 f"storage get vault/../../../../../../p/{vp}/storage/v1/object/vault/k.txt",
                 f"storage get ../../../../{vp}/storage/v1/object/vault/k.txt"):
        j = term(tc, pid, h, line)
        _refused(j)
        assert not any(e["type"] == "download" for e in j["events"]), line


@needs_pg
def test_g3_analytics_cannot_use_another_projects_session(tc, tapp, proj, victim):  # noqa: F811
    from tests.test_strata_db import analytics_session

    sid = analytics_session(tc, tapp, victim)
    r = tc.post(f"/strata/v1/projects/{victim['pid']}/analytics/{sid}/query",
                json={"query": "create table vtab as select 'ISO-VICTIM-ROW' as v"}, headers=victim["h"])
    assert r.status_code == 200, r.text
    pid, h = proj["pid"], proj["h"]
    for line in (f"analytics sql select * from vtab --session {sid}",
                 f"analytics sql select * from vtab --session ../../{victim['pid']}/analytics/{sid}"):
        _refused(term(tc, pid, h, line))


@needs_pg
def test_g3_dashboards_refresh_cannot_target_another_projects_dashboard(tc, tapp, proj, victim):  # noqa: F811
    pid, h, did = proj["pid"], proj["h"], victim["dashboard"]
    for line in (f"dashboards refresh {did}", f"dashboards refresh ../../{victim['pid']}/dashboards/{did}"):
        _refused(term(tc, pid, h, line))


@needs_pg
def test_g3_dbt_commands_cannot_target_another_projects_runs_or_jobs(tc, tapp, proj, victim):  # noqa: F811
    pid, h, rid = proj["pid"], proj["h"], victim["dbt_run"]
    for line in (f"dbt logs {rid}", f"dbt logs ../../../{victim['pid']}/dbt/runs/{rid}"):
        _refused(term(tc, pid, h, line))
    tc.post(f"/strata/v1/projects/{victim['pid']}/dbt/jobs", json={"name": "vjob", "commands": ["dbt build"],
                                                                     "schedule": "daily"}, headers=victim["h"])
    _refused(term(tc, pid, h, "dbt run --job vjob"))


@needs_pg
def test_g3_scripts_and_variables_cannot_target_another_project(tc, tapp, proj, victim):  # noqa: F811
    pid, h, vp = proj["pid"], proj["h"], victim["pid"]
    for line in ("script show secret-script", "run secret-script", f"script show ../../../{vp}/terminal/scripts/secret-script",
                 f"run ../../../{vp}/terminal/scripts/secret-script", f"script rm ../../../{vp}/terminal/scripts/secret-script",
                 f"var rm ../../../{vp}/terminal/variables/ISO_VAR", f"var set ../../../{vp}/terminal/variables/ISO_VAR x"):
        _refused(term(tc, pid, h, line))
    assert tc.get(f"/strata/v1/projects/{vp}/terminal/scripts/secret-script", headers=victim["h"]).status_code == 200
    assert tc.get(f"/strata/v1/projects/{vp}/terminal/variables", headers=victim["h"]).json()["items"]


@needs_pg
def test_g3_describe_and_tables_stay_in_the_own_project(tc, tapp, proj, victim):  # noqa: F811
    pid, h = proj["pid"], proj["h"]
    _refused(term(tc, pid, h, "describe loot"))
    _clean(term(tc, pid, h, "tables"))


@needs_pg
def test_g3_teradata_tdmcp_functions_aws_targets_stay_in_the_own_project(tc, tapp, proj, victim):  # noqa: F811
    pid, h, vp = proj["pid"], proj["h"], victim["pid"]
    for line in (f"teradata env start ../../../../../{vp}/ec/teradata/cloud/environments/x",
                 f"tdmcp call ../../../../{vp}/ec/emcp/tools/x", f"functions invoke ../../{vp}/functions/x",
                 f"aws unlink ../../{vp}", "aws link arn:aws:s3:::victim-bucket"):
        _refused(term(tc, pid, h, line))


# ---- the same person, two projects: does a target escape the terminal's project? ------------------------------

@needs_pg
def test_g3_targets_cannot_escape_to_a_sibling_project_of_the_same_person(tc, tapp, proj):  # noqa: F811
    """A terminal is opened on one project (terminal.open, strata:UseTerminal, its audit trail): its commands
    should not act on another project, even one the same person may use."""
    pid, h = proj["pid"], proj["h"]
    ws = tc.post(f"/strata/v1/orgs/{proj['org']['id']}/token", headers=proj["s"]).json()["workspace_id"]
    r = tc.post("/v1/projects", json={"workspace_id": ws, "name": "sibling"},
                headers={**h, "Idempotency-Key": uuid.uuid4().hex})
    assert r.status_code == 202, r.text
    sib = r.json()["project"]["id"]
    run(tapp)
    assert tc.put(f"/strata/v1/projects/{sib}/terminal/scripts/sib-script", json={"body": "echo ISO-SIBLING-SCRIPT"},
                  headers=h).status_code == 200
    assert tc.put(f"/strata/v1/projects/{sib}/terminal/variables/SIB_VAR", json={"value": "isosibvar"},
                  headers=h).status_code == 200
    leaks = {}
    for line in (f"script show ../../../{sib}/terminal/scripts/sib-script",
                 f"run ../../../{sib}/terminal/scripts/sib-script",
                 f"var rm ../../../{sib}/terminal/variables/SIB_VAR"):
        j = term(tc, pid, h, line)
        if j["ok"] or "ISO-SIBLING-SCRIPT" in j["text"]:
            leaks[line] = j["text"][:200]
    still = tc.get(f"/strata/v1/projects/{sib}/terminal/variables", headers=h).json()["items"]
    if not still:
        leaks["SIB_VAR deleted from the sibling project"] = "var rm reached it"
    drop_all_branch_databases(tapp)
    assert not leaks, leaks


# ---- the same, without an engine: how targets become paths ----------------------------------------------

def test_g3_targets_are_one_segment_and_paths_stay_in_the_project():
    from control_plane.strata.terminal import session as S

    assert S._seg("sib-script") == "sib-script" and S._seg("a/b") == "a%2Fb" and S._seg("50%") == "50%25"
    for bad in ("", ".", ".."):
        with pytest.raises(S.CommandError):
            S._seg(bad)
    assert S._enc_path("dir/file name.txt") == "dir/file%20name.txt"
    for bad in ("../x", "a/../../b", "./a", "a/."):
        with pytest.raises(S.CommandError):
            S._enc_path(bad)
    s = S.Session(None, project_id="prj_mine", token="t", principal_id="p", tenant_id="t", client_ip=None,
                  base_url="http://testserver")
    for ok in ("/v1/projects/prj_mine", "/v1/projects/prj_mine/resources", "/strata/v1/projects/prj_mine/api",
               "/p/prj_mine/rest/v1/todos?select=*", "/v1/whoami", "/v1/operations/op_1",
               "/strata/v1/projects/prj_mine/terminal/scripts/a%2Fb"):
        s._confine(ok)
    for bad in ("/strata/v1/projects/prj_mine/terminal/scripts/../../../prj_sib/terminal/scripts/x",
                "/strata/v1/projects/prj_mine/terminal/scripts/%2e%2e/%2e%2e/%2e%2e/prj_sib/terminal/scripts/x",
                "/strata/v1/projects/prj_mine/terminal/scripts/%252e%252e/x", "/strata/v1/projects/prj_sib/api",
                "/v1/projects/prj_mine2", "/p/prj_sib/rest/v1/t", "http://testserver/v1/projects/prj_mine",
                "//evil/v1/projects/prj_mine", "/v1/operations/op_1/../../projects/prj_sib", "/v1/tenants",
                "/strata/v1/projects/prj_mine/./api", "strata/v1/projects/prj_mine/api", ""):
        with pytest.raises(S.CommandError):
            s._confine(bad)
