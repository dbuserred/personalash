"""python -m control_plane wipe-projects (control_plane/wipe.py): every project in a non-production
deployment deleted through the normal project.delete, their backups removed at once, leftovers of
deleted projects swept from the engine; accounts and organizations kept."""
import dataclasses
import json
import os
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import func, select

from control_plane import wipe as wipe_mod
from control_plane.adapters.mercury import db_name, owner_role
from control_plane.models import AuditEvent, Backup, Operation, Project, Resource, Tenant


@pytest.fixture
def settings(settings):
    return dataclasses.replace(settings, environment="staging")


def _wipe(platform, run, **kw):
    lines = []
    out = wipe_mod.wipe(platform, drive=run, poll_s=0, timeout_s=120, out=lines.append, **kw)
    return out, "\n".join(lines)


def _project_with_everything(client, dev, run, name):
    """A project with a second branch (and an endpoint on it), an analytics session and a manual
    backup beside the automatic one."""
    pid, _ = dev.create_project(name=name, run=run)
    database, main = dev.one(pid, "database"), dev.one(pid, "branch")
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "branch", "name": "feature", "parent_id": database["id"],
        "spec": {"from_branch": main["id"]}})
    assert r.status_code == 202, r.text
    run()
    feature = dev.one(pid, "branch", "feature")
    assert client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "endpoint", "name": "feature-rw", "parent_id": feature["id"],
        "spec": {"mode": "read_write", "max_cu": 1}}).status_code == 202
    assert client.post(f"/v1/projects/{pid}/services", json={"service": "analytics"}, headers=dev.h).status_code == 202
    run()
    assert client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "analytics", "kind": "session", "name": "s1", "spec": {"ttl_s": 600}}).status_code == 202
    assert client.post(f"/v1/projects/{pid}/backups", json={"resource_id": feature["id"]},
                       headers=dev.h).status_code == 202
    run()
    return pid


def _counts(platform):
    with platform.sessions() as db:
        return {
            "projects": db.scalar(select(func.count()).select_from(Project).where(Project.deleted_at.is_(None))),
            "resources": db.scalar(select(func.count()).select_from(Resource).where(Resource.deleted_at.is_(None))),
            "backups": db.scalar(select(func.count()).select_from(Backup).where(Backup.deleted_at.is_(None))),
            "operations": db.scalar(select(func.count()).select_from(Operation)),
            "tenants": db.scalar(select(func.count()).select_from(Tenant)),
        }


def _backup_files(platform, pids):
    with platform.sessions() as db:
        return [Path(b.artifact["path"]) for b in db.scalars(select(Backup).where(Backup.project_id.in_(pids)))
                if b.artifact.get("path")]


def test_refuses_in_production_whatever_the_flags(app, platform, run):
    for env in ("production", "PROD", "prod-us", "", "unknown"):
        platform.settings = dataclasses.replace(platform.settings, environment=env)
        with pytest.raises(wipe_mod.Refused) as exc:
            wipe_mod.wipe(platform, yes=True, include_legal_hold=True, drive=run, out=lambda s: None)
        assert ("never runs in production" in str(exc.value)) == (env.lower().startswith("prod") or env == "PROD")
    platform.settings = dataclasses.replace(platform.settings, environment="staging", standby=True)
    with pytest.raises(wipe_mod.Refused, match="standby"):
        wipe_mod.wipe(platform, yes=True, out=lambda s: None)


def test_cli_refuses_in_production_before_touching_anything(monkeypatch):
    from control_plane.__main__ import main

    monkeypatch.setenv("CP_ENVIRONMENT", "production")
    monkeypatch.setenv("CP_DATABASE_URL", "sqlite:///nonexistent-dir/never-created.db")
    with pytest.raises(SystemExit) as exc:
        main(["wipe-projects", "--yes", "--include-legal-hold"])
    assert "never runs in production" in str(exc.value.code)


def test_dry_run_lists_everything_and_changes_nothing(client, signup, run, platform):
    a, b = signup(), signup()
    pa = _project_with_everything(client, a, run, "alpha")
    pb, _ = b.create_project(name="beta", run=run)
    before, files = _counts(platform), _backup_files(platform, [pa, pb])
    out, text = _wipe(platform, run)
    assert out["dry_run"] and _counts(platform) == before
    assert files and all(f.exists() for f in files)
    assert pa in text and pb in text and "alpha" in text and "DRY RUN" in text and "nothing was changed" in text
    org = next(o for o in out["inventory"]["organizations"] if o["id"] == a.tenant_id)
    assert org["projects"][0]["branches"] == 2 and org["projects"][0]["backups"] >= 2
    assert out["inventory"]["totals"]["projects"] == 2
    with platform.sessions() as db:
        assert not db.scalars(select(AuditEvent).where(AuditEvent.action.like("platform.wipe_projects%"))).all()


def test_wipe_deletes_every_project_and_backup_keeping_accounts_and_legal_holds(client, signup, paid_tenant, run,
                                                                                platform):
    a, b, corp = signup(), signup(), paid_tenant()
    pa = _project_with_everything(client, a, run, "alpha")
    pa2, _ = a.create_project(name="alpha-two", run=run)
    pb = _project_with_everything(client, b, run, "beta")
    pc, _ = corp.create_project(name="corp-app", run=run)
    pids = [pa, pa2, pb, pc]
    files = _backup_files(platform, pids)
    with platform.sessions() as db:
        held = db.scalars(select(Backup).where(Backup.project_id == pb)).first()
        held.legal_hold = True
        held_id, held_path = held.id, Path(held.artifact["path"])
        branch_dbs = [db_name(r.id) for r in db.scalars(select(Resource).where(
            Resource.project_id.in_(pids), Resource.kind == "branch"))]
        sessions = [r.id for r in db.scalars(select(Resource).where(Resource.kind == "session"))]
        db.commit()
    assert len(branch_dbs) == 6 and len(sessions) == 2
    backend = platform.registry.get("mercury").backend
    assert all(backend.database_exists(n) for n in branch_dbs)

    out, text = _wipe(platform, run, yes=True)
    assert out["ok"], text
    assert out["projects_deleted"] == 4 and not out["failed"] and not out["live_projects_left"]
    with platform.sessions() as db:
        projs = {p.id: p for p in db.scalars(select(Project).where(Project.id.in_(pids)))}
        assert all(p.deleted_at is not None and p.state == "deleted" for p in projs.values())
        assert not db.scalars(select(Resource).where(Resource.project_id.in_(pids),
                                                     Resource.deleted_at.is_(None))).all()
        ops = db.scalars(select(Operation).where(Operation.type == "project.delete",
                                                 Operation.project_id.in_(pids))).all()
        assert len(ops) == 4 and all(o.state == "succeeded" and o.requester_id == "platform:admin" for o in ops)
        rows = {r.id: r for r in db.scalars(select(Backup).where(Backup.project_id.in_(pids)))}
        assert rows[held_id].deleted_at is None
        assert all(r.deleted_at is not None and r.state == "deleted" for i, r in rows.items() if i != held_id)
        # Accounts and organizations stay.
        assert all(db.get(Tenant, d.tenant_id).state == "ready" for d in (a, b, corp))
        actions = [e.action for e in db.scalars(select(AuditEvent).where(
            AuditEvent.action.like("platform.wipe_projects%")))]
        assert actions.count("platform.wipe_projects.started") == 1
        assert actions.count("platform.wipe_projects.finished") == 1 and actions.count("platform.wipe_projects") == 3
    assert held_path.exists() and not any(f.exists() for f in files if f != held_path)
    assert not any(backend.database_exists(n) for n in branch_dbs)
    assert held_id in text and "legal hold" in text
    for d in (a, b, corp):
        r = client.get("/v1/projects", headers=d.h)
        assert r.status_code == 200 and r.json()["items"] == []  # the account still signs in

    # Again: nothing left to do but the held backup, which stays.
    before = _counts(platform)
    again, text = _wipe(platform, run, yes=True)
    assert again["ok"] and again["projects_deleted"] == 0 and again["backups_deleted"] == 0
    assert [b["backup_id"] for b in again["backups_kept_legal_hold"]] == [held_id]
    after = _counts(platform)
    assert {k: v for k, v in after.items() if k != "operations"} == {k: v for k, v in before.items()
                                                                     if k != "operations"}
    assert after["operations"] == before["operations"]

    # With --include-legal-hold, the held backup goes too.
    final, _ = _wipe(platform, run, yes=True, include_legal_hold=True)
    assert final["ok"] and final["backups_deleted"] == 1 and not held_path.exists()
    with platform.sessions() as db:
        assert db.get(Backup, held_id).deleted_at is not None


def test_engine_sweep_drops_only_deleted_projects_databases(client, dev, run, platform):
    keep, _ = dev.create_project(name="keep", run=run)
    gone, _ = dev.create_project(name="gone", run=run)
    with platform.sessions() as db:
        gone_branch = db.scalars(select(Resource).where(Resource.project_id == gone, Resource.kind == "branch")).one()
        gone_db = db.scalars(select(Resource).where(Resource.project_id == gone, Resource.kind == "database")).one()
        keep_branch = db.scalars(select(Resource).where(Resource.project_id == keep, Resource.kind == "branch")).one()
        gone_branch_id, gone_owner = gone_branch.id, owner_role(gone_db.id)
        keep_name = db_name(keep_branch.id)
    assert client.delete(f"/v1/projects/{gone}", headers=dev.h).status_code == 202
    run()
    # An interrupted teardown left the deleted project's database and owner role behind; beside
    # them, a database that belongs to no project at all.
    backend = platform.registry.get("mercury").backend
    backend.ensure_owner_role(gone_owner)
    backend.ensure_database(db_name(gone_branch_id), gone_owner, None)
    unrelated_owner = "o_wipetestunrelated00"
    backend.ensure_owner_role(unrelated_owner)
    backend.ensure_database("b_wipetestunrelated00", unrelated_owner, None)
    try:
        with platform.sessions() as db:
            left = wipe_mod.engine_leftovers(platform, db)
        assert left["databases"] == [db_name(gone_branch_id)] and gone_owner in left["roles"]
        assert "b_wipetestunrelated00" in left["unrecognised_databases"]
        # The live project is wiped in the same run; its database goes through its own teardown.
        out, text = _wipe(platform, run, yes=True)
        assert out["ok"], text
        assert out["engine_dropped"]["databases"] == [db_name(gone_branch_id)]
        assert gone_owner in out["engine_dropped"]["roles"] and unrelated_owner not in out["engine_dropped"]["roles"]
        assert not backend.database_exists(db_name(gone_branch_id)) and not backend.database_exists(keep_name)
        assert backend.database_exists("b_wipetestunrelated00")
        assert unrelated_owner in backend.roles_with_prefix(unrelated_owner)
        assert "match no project" in text
    finally:
        backend.drop_database("b_wipetestunrelated00")
        backend.drop_role(unrelated_owner)


def test_waits_for_an_operation_in_flight_and_cancels_one_not_started(client, dev, run, platform):
    pid, _ = dev.create_project(name="busy", run=run)
    # A suspend accepted but not yet run: the wipe cancels it (it hasn't started) and deletes.
    r = client.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    assert r.status_code == 202
    out, text = _wipe(platform, run, yes=True)
    assert out["ok"], text
    assert "cancelled project.suspend" in text and out["projects_deleted"] == 1
    with platform.sessions() as db:
        assert db.get(Project, pid).deleted_at is not None
        assert db.get(Operation, r.json()["operation"]["id"]).state == "cancelled"


# ---- deploy/aws/deploy.sh wipe-projects, against fake aws and kubectl that record every call --------

DEPLOY = Path(__file__).resolve().parents[1] / "deploy/aws/deploy.sh"
FAKE = r'''#!/usr/bin/env python3
import json, os, sys
tool = os.path.basename(sys.argv[0])
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps([tool] + sys.argv[1:]) + "\n")
a = sys.argv[1:]
if tool == "aws" and a[:2] == ["ssm", "get-parameter"]:
    print(json.dumps({"regions": {"primary": {"region": "us-east-1", "cluster": "cp-staging-use1"},
                                  "recovery": {"region": "us-east-2", "cluster": "cp-staging-use2"}}}))
elif tool == "kubectl" and "current-context" in a:
    print("cp-staging-primary")
elif tool == "kubectl" and "get" in a and "cluster" in a:
    print("14d")
elif tool == "kubectl" and "exec" in a:
    print("organization demo (tnt_1): 1 project(s)\n  prj_1  shop  ready")
'''


@pytest.fixture
def fake(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for tool in ("aws", "kubectl"):
        (bin_ / tool).write_text(FAKE)
        (bin_ / tool).chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_ACTIONS", "CP_ENV")}
    return {**env, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_LOG": str(tmp_path / "log")}


def _deploy(env, *args, stdin=""):
    r = subprocess.run(["bash", str(DEPLOY), "wipe-projects", *args], env=env, input=stdin,
                       capture_output=True, text=True)
    log = Path(env["FAKE_LOG"])
    calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    return r, [c for c in calls if c[0] == "kubectl" and "exec" in c]


def test_deploy_wipe_runs_nothing_but_the_dry_run_without_the_typed_confirmation(fake):
    for answer in ("", "yes\n", "wipe\n", "wipe production\n", "Wipe Staging\n"):
        r, execs = _deploy(fake, stdin=answer)
        assert r.returncode != 0 and "nothing was changed" in r.stderr, (answer, r.stderr)
        assert execs and all("--dry-run" in c and "--yes" not in c for c in execs), execs
        assert "prj_1" in r.stdout  # the list was shown before the question
        Path(fake["FAKE_LOG"]).unlink()


def test_deploy_wipe_deletes_after_wipe_staging_in_the_writer_region(fake):
    r, execs = _deploy(fake, stdin="wipe staging\n")
    assert r.returncode == 0, r.stderr
    assert len(execs) == 2 and "--dry-run" in execs[0] and "--yes" in execs[1]
    assert all("deploy/cp-control-plane-api" in c and "-i" not in c for c in execs)
    assert all(c[c.index("--") + 5] == "staging" for c in execs)  # the fallback CP_ENVIRONMENT
    assert "14d" in r.stdout and "engine-backups" in r.stdout


def test_deploy_wipe_flags_reach_the_pod_and_yes_skips_the_question(fake):
    r, execs = _deploy(fake, "--yes", "--include-legal-hold")
    assert r.returncode == 0, r.stderr
    assert "--yes" in execs[-1] and all("--include-legal-hold" in c for c in execs)


def test_deploy_wipe_refuses_in_github_actions_and_production(fake):
    r, execs = _deploy({**fake, "GITHUB_ACTIONS": "true"}, "--yes", stdin="wipe staging\n")
    assert r.returncode != 0 and "GitHub Actions" in r.stderr and not execs
    assert not Path(fake["FAKE_LOG"]).exists()  # not even a read
    r, execs = _deploy({**fake, "CP_ENV": "production"}, "--yes", stdin="wipe production\n")
    assert r.returncode != 0 and "never runs in production" in r.stderr and not execs
