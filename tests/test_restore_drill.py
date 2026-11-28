"""Restore drills (docs/runbooks/restore-drills.md): the engine's real backups restored into a
throwaway cluster every week, verified, deleted, and recorded with the HA-09 drills.

The kind rehearsal has no object store to restore from, so these are offline: the drill's logic
against a fake Kubernetes API and a fake engine (and its SQL against a real Postgres when CI has
one), the manifests, the Terraform role, what the control plane records and exports, the alert,
and deploy.sh's part against the fakes of test_switchover.py.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def _drill():
    spec = importlib.util.spec_from_file_location("restore_drill", ROOT / "deploy/aws/k8s/restore_drill.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


CFG = {
    "namespace": "cp", "mode": "writer", "source_cluster": "engine", "source_path": "s3://cp-staging-use1-engine-backups-1/engine",
    "source_server": "engine", "drill_cluster": "engine-restore-drill", "role_arn": "arn:aws:iam::1:role/drill",
    "image": "ghcr.io/cloudnative-pg/postgresql:17.12-system-trixie", "storage_class": "cp-gp3", "storage_size": "50Gi",
    "max_connections": "400", "report_url": "", "ready_timeout_s": 600, "archive_timeout_s": 60, "region": "us-east-1",
}


class Engine:
    """Just enough of Postgres for the drill: the canary table, WAL names and the archiver."""

    def __init__(self, rows=None, archives=True):
        self.rows = list(rows or [])   # (id, token, written_at_us)
        self.archives = archives
        self.wal = 0x10
        self.archived = 0x0F
        self.writes = []

    def cursor(self):
        return Cursor(self)

    def close(self):
        pass


class Cursor:
    def __init__(self, db):
        self.db, self.result = db, None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, args=()):
        db = self.db
        name = lambda n: f"00000001000000000000{n:04X}"  # noqa: E731
        if sql.startswith("CREATE TABLE"):
            db.writes.append("ddl")
        elif sql.startswith("INSERT INTO cp_restore_canary"):
            db.rows.append((len(db.rows) + 1, args[0], 1_700_000_000_000_000 + len(db.rows)))
            db.writes.append("insert")
        elif "pg_walfile_name" in sql:
            self.result = (name(db.wal),)
        elif "pg_switch_wal" in sql:
            db.wal += 1
            if db.archives:
                db.archived = db.wal - 1
            self.result = ("0/0",)
        elif "pg_stat_archiver" in sql:
            self.result = (name(db.archived),)
        elif "to_regclass" in sql:
            self.result = (bool(db.rows) or "ddl" in db.writes,)
        elif sql.startswith("SELECT count(*), coalesce(max(id)"):
            rows = [r for r in db.rows if r[0] <= args[0]]
            agg = ",".join(f"{i}:{t}:{w}" for i, t, w in rows)
            self.result = (len(rows), max((r[0] for r in rows), default=0),
                           hashlib.md5(agg.encode()).hexdigest() if rows else "")
        elif "WHERE token = %s" in sql:
            self.result = (sum(1 for r in db.rows if r[1] == args[0]),)
        elif "pg_database" in sql:
            self.result = (3,)
        elif "pg_is_in_recovery" in sql:
            self.result = (False,)
        else:
            raise AssertionError(sql)

    def fetchone(self):
        return self.result


class Kube:
    def __init__(self, ready_after=1, leftover=False):
        self.clusters, self.created, self.deleted, self.polls = {}, [], [], 0
        self.ready_after = ready_after
        if leftover:
            self.clusters["engine-restore-drill"] = {"status": {}}

    def cluster(self, ns, name):
        c = self.clusters.get(name)
        if c is not None and name in [m["metadata"]["name"] for m in self.created]:
            self.polls += 1
            if self.ready_after is not None and self.polls >= self.ready_after:
                c["status"] = {"phase": "Cluster in healthy state",
                               "conditions": [{"type": "Ready", "status": "True"}]}
        return c

    def create_cluster(self, ns, manifest):
        self.created.append(manifest)
        self.clusters[manifest["metadata"]["name"]] = {"status": {"phase": "Setting up primary"}}

    def delete_cluster(self, ns, name):
        self.deleted.append(name)
        self.clusters.pop(name, None)

    def secret(self, ns, name):
        return {"username": "postgres", "password": f"pw-{name}"}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def _run(live, restored, kube, cfg=CFG):
    m = _drill()
    clock = Clock()
    seen = []

    def connect(host, creds):
        seen.append((host, creds["password"]))
        return live if host.startswith("engine-r") and not host.startswith("engine-restore") else restored

    return m.run(cfg, kube, connect=connect, now=clock.now, sleep=clock.sleep), seen


def test_a_good_backup_passes_and_the_throwaway_cluster_is_deleted():
    live = Engine(rows=[(1, "old", 1)])
    restored = Engine()
    kube = Kube(ready_after=3)
    m, clock = _drill(), Clock()

    def connect(host, creds):
        if host.startswith("engine-restore-drill"):
            restored.rows = list(live.rows)  # what was archived: everything the live engine had then
            return restored
        return live

    result = m.run(CFG, kube, connect=connect, now=clock.now, sleep=clock.sleep)
    assert result["passed"], result
    meas = result["measured"]
    assert meas["canary_rows_match"] and meas["checksum_match"] and meas["fresh_canary_restored"]
    assert meas["reference_rows"] == 2 and meas["restored_rows"] == 2
    assert result["rto_s"] == meas["rto_s"] > 0
    assert live.writes == ["ddl", "insert"]  # a fresh canary, then nothing else written
    assert kube.deleted == ["engine-restore-drill"] and result["details"]["cleaned_up"]
    (man,) = kube.created
    spec = man["spec"]
    assert spec["bootstrap"] == {"recovery": {"source": "drill-source"}}
    assert "backup" not in spec  # it never archives into the bucket it tests
    src = spec["externalClusters"][0]["barmanObjectStore"]
    assert src["destinationPath"] == CFG["source_path"] and src["serverName"] == "engine"
    assert src["s3Credentials"] == {"inheritFromIAMRole": True}
    assert spec["serviceAccountTemplate"]["metadata"]["annotations"]["eks.amazonaws.com/role-arn"] == CFG["role_arn"]
    assert spec["postgresql"]["parameters"]["max_connections"] == "400" and spec["instances"] == 1
    assert "pw-engine-superuser" not in json.dumps(result)  # no credential in the result


def test_a_restore_missing_rows_fails_and_still_cleans_up():
    live = Engine(rows=[(1, "a", 1), (2, "b", 2)])
    restored = Engine(rows=[(1, "a", 1)])  # the archive lost the newest rows
    kube = Kube()
    result, _ = _run(live, restored, kube)
    assert not result["passed"]
    assert result["measured"]["canary_rows_match"] is False and result["measured"]["fresh_canary_restored"] is False
    assert "differs" in result["details"]["error"]
    assert kube.deleted == ["engine-restore-drill"]


def test_a_changed_row_fails_on_the_checksum():
    live = Engine(rows=[(1, "a", 1)])
    restored = Engine()
    kube = Kube()
    m, clock = _drill(), Clock()

    def connect(host, creds):
        if host.startswith("engine-restore-drill"):
            restored.rows = [(i, t if i != 1 else "tampered", w) for i, t, w in live.rows]
            return restored
        return live

    result = m.run(CFG, kube, connect=connect, now=clock.now, sleep=clock.sleep)
    assert not result["passed"] and result["measured"]["canary_rows_match"] and not result["measured"]["checksum_match"]


def test_wal_that_never_archives_fails_before_anything_is_restored():
    live = Engine(rows=[(1, "a", 1)], archives=False)
    kube = Kube()
    result, _ = _run(live, Engine(), kube)
    assert not result["passed"] and "wasn't archived" in result["details"]["error"]
    assert not kube.created and not kube.deleted


def test_a_cluster_that_never_gets_ready_fails_with_its_phase_and_is_deleted():
    kube = Kube(ready_after=None)
    result, _ = _run(Engine(rows=[(1, "a", 1)]), Engine(), kube, cfg={**CFG, "ready_timeout_s": 60})
    assert not result["passed"] and "wasn't ready in 60 s" in result["details"]["error"]
    assert "Setting up primary" in result["details"]["error"]
    assert kube.deleted == ["engine-restore-drill"]


def test_a_cluster_an_earlier_drill_left_is_removed_first():
    kube = Kube(leftover=True)
    live = Engine(rows=[(1, "a", 1)])
    m, clock = _drill(), Clock()

    def connect(host, creds):
        if host.startswith("engine-restore-drill"):
            return Engine(rows=list(live.rows))
        return live

    result = m.run(CFG, kube, connect=connect, now=clock.now, sleep=clock.sleep)
    assert result["passed"], result
    assert kube.deleted == ["engine-restore-drill", "engine-restore-drill"]  # before and after


def test_the_standby_writes_nothing_and_needs_a_canary_to_compare():
    live = Engine()
    kube = Kube()
    result, seen = _run(live, Engine(), kube, cfg={**CFG, "mode": "standby"})
    assert not result["passed"] and "no canary rows" in result["details"]["error"]
    assert live.writes == [] and not kube.created
    assert seen[0][0] == "engine-r.cp.svc"  # the replica, read-only
    live = Engine(rows=[(1, "a", 1), (2, "b", 2)])
    m, clock = _drill(), Clock()
    result = m.run({**CFG, "mode": "standby"}, Kube(), now=clock.now, sleep=clock.sleep,
                   connect=lambda host, creds: live if host == "engine-r.cp.svc" else Engine(rows=list(live.rows)))
    assert result["passed"] and result["measured"]["fresh_canary_restored"] is None and live.writes == []


def test_main_prints_one_result_line_and_reports(monkeypatch, capsys):
    m = _drill()
    sent = {}
    monkeypatch.setenv("SOURCE_PATH", "s3://b/engine")
    monkeypatch.setenv("ENGINE_IMAGE", "img")
    monkeypatch.setenv("REPORT_URL", "http://cp-control-plane:8080")
    monkeypatch.setenv("CP_ADMIN_TOKEN", "tok")
    monkeypatch.setattr(m, "Kube", lambda: None)
    monkeypatch.setattr(m, "run", lambda cfg, kube: {"passed": True, "rto_s": 12.5, "measured": {}, "details": {}})
    monkeypatch.setattr(m, "report", lambda result, url, token: sent.update(url=url, token=token))
    assert m.main() == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("RESTORE-DRILL-OK rto=12.5s")
    assert json.loads(out[1].split(" ", 1)[1])["passed"] is True
    assert sent == {"url": "http://cp-control-plane:8080", "token": "tok"}
    assert "tok" not in "\n".join(out)


@pytest.mark.skipif(not os.environ.get("CP_TEST_MERCURY_URL"), reason="needs a real Postgres (CI has one)")
def test_the_reference_sql_on_real_postgres():
    import psycopg

    m = _drill()
    with psycopg.connect(os.environ["CP_TEST_MERCURY_URL"], autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS cp_restore_canary")
        try:
            assert m.reference(c) == {"rows": 0, "max_id": 0, "checksum": ""}
            with c.cursor() as cur:
                cur.execute(m.CANARY_DDL)
                for t in ("a", "b", "c"):
                    cur.execute("INSERT INTO cp_restore_canary (token) VALUES (%s)", (t,))
            ref = m.reference(c)
            assert ref["rows"] == 3 and ref["max_id"] == 3 and len(ref["checksum"]) == 32
            assert m.reference(c, 2)["rows"] == 2 and m.reference(c, 2)["checksum"] != ref["checksum"]
            c.execute("SET TIME ZONE 'Asia/Tokyo'")
            assert m.reference(c) == ref  # times are compared as numbers, not text
            c.execute("UPDATE cp_restore_canary SET token = 'x' WHERE id = 2")
            assert m.reference(c)["checksum"] != ref["checksum"]
        finally:
            c.execute("DROP TABLE IF EXISTS cp_restore_canary")


# ---- the manifests and Terraform -------------------------------------------------------------------

def test_the_cronjob_and_its_rbac_are_minimal():
    docs = list(yaml.safe_load_all((ROOT / "deploy/aws/k8s/restore-drill-cronjob.yaml").read_text()))
    kinds = {d["kind"]: d for d in docs}
    assert set(kinds) == {"ServiceAccount", "Role", "RoleBinding", "CronJob"}
    rules = kinds["Role"]["rules"]
    assert {r["resources"][0] for r in rules} == {"clusters", "secrets"}
    for r in rules:
        assert r.get("resourceNames") or r["verbs"] == ["create"], r  # create can't name its object
        assert "*" not in r["verbs"] and "list" not in r["verbs"] and "watch" not in r["verbs"]
    secrets = next(r for r in rules if r["resources"] == ["secrets"])
    assert secrets["resourceNames"] == ["engine-superuser", "engine-restore-drill-superuser"] and secrets["verbs"] == ["get"]
    cj = kinds["CronJob"]["spec"]
    assert cj["schedule"] == "17 4 * * 0" and cj["concurrencyPolicy"] == "Forbid" and cj["suspend"] == "__SUSPEND__"
    pod = cj["jobTemplate"]["spec"]["template"]["spec"]
    assert pod["serviceAccountName"] == "cp-restore-drill"
    c = pod["containers"][0]
    assert c["securityContext"]["readOnlyRootFilesystem"] and c["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    env = {e["name"]: e for e in c["env"]}
    assert env["CP_ADMIN_TOKEN"]["valueFrom"]["secretKeyRef"] == {"name": "cp-secrets", "key": "CP_ADMIN_TOKEN"}
    for name in ("MODE", "SOURCE_PATH", "DRILL_ROLE_ARN", "ENGINE_IMAGE", "REPORT_URL"):
        assert env[name]["value"].startswith("__"), name


def test_terraform_gives_the_drill_cluster_read_only_access_to_the_archives():
    tf = (ROOT / "deploy/aws/terraform/modules/region/restore_drill.tf").read_text()
    actions = set(re.findall(r'"((?:s3|kms):[A-Za-z*]+)"', tf))
    assert actions == {"s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation", "kms:Decrypt", "kms:DescribeKey"}
    assert 'namespace_service_accounts = ["${var.namespace}:engine-restore-drill"]' in tf
    assert "var.engine_read_bucket_arns" in tf and "var.engine_read_kms_key_arns" in tf
    staging = (ROOT / "deploy/aws/terraform/staging/restore_drill.tf").read_text()
    assert re.search(r'variable "enable_restore_drills" \{[^}]*default\s*=\s*true', staging, re.S)
    main = (ROOT / "deploy/aws/terraform/staging/main.tf").read_text()
    assert main.count("enable_restore_drills = var.enable_restore_drills") == 2
    assert "drill_role    = module.recovery.restore_drill_role_arn" in main


# ---- the control plane records and exports it ---------------------------------------------------

def test_a_reported_drill_is_recorded_exported_and_kept_apart_from_ha09(settings, client, admin, app):
    from control_plane import metrics

    app.state.controller.run_once()
    body = {"passed": True, "rto_s": 842.5, "measured": {"canary_rows_match": True, "checksum_match": True},
            "details": {"mode": "writer"}}
    r = client.post("/v1/platform/restore-drills", json=body, headers=admin)
    assert r.status_code == 200, r.text
    assert r.json()["scenario"] == "engine_restore" and r.json()["duration_s"] == 842.5
    rec = client.get("/v1/platform/recovery-tests", headers=admin).json()["record"]
    assert set(rec["scenarios"]) == {"region_loss", "zone_loss", "dependency_loss", "data_plane_independence"}
    assert rec["restore_drill"]["current"] and rec["restore_drill"]["rto_s"] == 842.5
    assert rec["launch_ready"] is False  # restore drills don't stand in for the HA-09 drills
    metrics._cache.clear()
    text = metrics.render(app.state.platform)
    lines = {line.split(" ")[0]: float(line.split(" ")[1]) for line in text.splitlines()
             if line.startswith("cp_restore_drill") or line.startswith("cp_drill_last_pass")}
    assert lines["cp_restore_drill_duration_seconds"] == 842.5
    assert lines["cp_restore_drill_last_run_success"] == 1
    assert lines["cp_restore_drill_last_success_timestamp"] > 1_600_000_000
    assert not any("engine_restore" in k for k in lines)  # not one of CPRecoveryDrillsStale's four

    client.post("/v1/platform/restore-drills", json={**body, "passed": False, "rto_s": 30}, headers=admin)
    metrics._cache.clear()
    text = metrics.render(app.state.platform)
    assert "cp_restore_drill_last_run_success 0" in text and "cp_restore_drill_duration_seconds 30" in text
    rec = client.get("/v1/platform/recovery-tests", headers=admin).json()["record"]["restore_drill"]
    assert rec["last_run_passed"] is False and rec["rto_s"] == 842.5  # the last pass still stands


def test_only_the_operator_records_a_drill(client, dev):
    r = client.post("/v1/platform/restore-drills", json={"passed": True, "rto_s": 1}, headers=dev.h)
    assert r.status_code in (401, 403)
    r = client.post("/v1/platform/restore-drills", json={"passed": True, "rto_s": 1})
    assert r.status_code in (401, 403)


def test_no_metrics_before_the_first_drill(app):
    from control_plane import metrics

    metrics._cache.clear()
    assert "cp_restore_drill" not in metrics.render(app.state.platform)


def test_the_alert_and_its_runbook():
    rules = yaml.safe_load((ROOT / "deploy/monitoring/rules/control-plane.yaml").read_text())
    rule = next(r for g in rules["groups"] for r in g["rules"] if r.get("alert") == "CPRestoreDrillStale")
    assert "8 * 86400" in rule["expr"] and "cp_restore_drill_last_success_timestamp" in rule["expr"]
    assert 'cronjob="restore-drill"' in rule["expr"] and "kube_cronjob_spec_suspend == 0" in rule["expr"]
    assert rule["labels"]["severity"] == "warning"
    assert rule["annotations"]["runbook_url"].endswith("/docs/runbooks/restore-drills.md")
    rb = (ROOT / "docs/runbooks/restore-drills.md").read_text()
    assert rb.startswith("# CPRestoreDrillStale") and "deploy/aws/deploy.sh restore-drill" in rb


# ---- deploy.sh ----------------------------------------------------------------------------------

def test_deploy_installs_the_drill_in_the_writer_and_suspends_it_in_the_standby(tmp_path):
    from tests.test_deploy_secrets import ESO_CONFIG, _make_fake

    fake = _make_fake(tmp_path)
    fake.cluster("primary", owner="cp-secrets")
    fake.cluster("recovery", owner="cp-secrets")
    fake.run("primary", "--image", "v1")
    fake.run("recovery", "--image", "v1")
    calls = fake.calls()
    cron = {c["ctx"]: c["stdin"] for c in calls if c.get("argv", [])[:1] == ["apply"] and "kind: CronJob" in c.get("stdin", "")
            and "name: restore-drill" in c.get("stdin", "")}
    writer, standby = cron["cp-staging-primary"], cron["cp-staging-recovery"]
    assert "suspend: false" in writer and '{name: MODE, value: "writer"}' in writer
    assert '{name: REPORT_URL, value: "http://cp-control-plane:8080"}' in writer
    assert "suspend: true" in standby and '{name: MODE, value: "standby"}' in standby and '{name: REPORT_URL, value: ""}' in standby
    for doc in (writer, standby):  # both restore from the writer's archive, each with its own region's role
        assert '{name: SOURCE_PATH, value: "s3://engine-use1/engine"}' in doc
        assert "__" not in doc
    assert "cp-staging-primary-engine-restore-drill" in writer and "cp-staging-recovery-engine-restore-drill" in standby
    assert any(c.get("argv", [])[:3] == ["create", "configmap", "restore-drill"] for c in calls)
    assert ESO_CONFIG["regions"]["primary"]["drill_role"]


def test_without_the_role_no_drill_is_installed(tmp_path):
    from tests.test_deploy_secrets import ESO_CONFIG, _make_fake

    cfg = {**ESO_CONFIG, "regions": {s: {k: v for k, v in r.items() if k != "drill_role"}
                                     for s, r in ESO_CONFIG["regions"].items()}}
    fake = _make_fake(tmp_path)
    fake.cluster("primary", owner="cp-secrets")
    fake.run("primary", "--image", "v1", config=cfg)
    calls = fake.calls()
    assert not any("kind: CronJob" in c.get("stdin", "") and "restore-drill" in c.get("stdin", "") for c in calls)
    assert any(c.get("argv", [])[:3] == ["delete", "cronjob", "restore-drill"] for c in calls)


def test_restore_drill_in_the_standby_records_through_the_writer(tmp_path):
    from tests.test_deploy_secrets import _make_fake

    fake = _make_fake(tmp_path)
    fake.run("restore-drill", "recovery")
    calls = fake.calls()
    job = next(c for c in calls if c.get("argv", [])[:2] == ["create", "job"])
    assert job["ctx"] == "cp-staging-recovery" and "--from=cronjob/restore-drill" in job["argv"]
    post = next(c for c in calls if c.get("argv", [])[:1] == ["exec"] and "restore-drills" in " ".join(c["argv"]))
    assert post["ctx"] == "cp-staging-primary"  # the writer: the standby serves nothing
    assert json.loads(post["stdin"])["passed"] is True


def test_restore_drill_store_restores_rds_to_a_throwaway_instance_checks_it_and_deletes_it(tmp_path):
    from tests.test_deploy_secrets import LOGGED_AWS, _make_fake

    fake = _make_fake(tmp_path)
    (tmp_path / "bin" / "aws").write_text(LOGGED_AWS.replace(
        'elif a[:2] == ["sts", "get-caller-identity"]:',
        '''elif a[:2] == ["rds", "describe-db-instances"] and a[a.index("--db-instance-identifier") + 1].endswith("-drill"):
    print("cp-staging-use1-store-drill.abc.us-east-1.rds.amazonaws.com")
elif a[:2] == ["rds", "describe-db-instances"]:
    print("cp-staging-use1-db\tcp-staging-use1-pg16\tsg-1,sg-2")
elif a[:2] == ["rds", "delete-db-instance"] and not os.path.exists(os.environ["FAKE_STATE"] + "/restored"):
    sys.exit(254)  # DBInstanceNotFound: no drill left from before
elif a[:2] == ["rds", "restore-db-instance-to-point-in-time"]:
    open(os.environ["FAKE_STATE"] + "/restored", "w").close()
elif a[:2] == ["sts", "get-caller-identity"]:'''))
    fake.run("restore-drill", "primary", "--store")
    aws = [c["aws"] for c in fake.calls() if "aws" in c]
    restore = next(a for a in aws if a[:2] == ["rds", "restore-db-instance-to-point-in-time"])
    for flag in ("--use-latest-restorable-time", "--no-multi-az", "--no-publicly-accessible", "--no-deletion-protection"):
        assert flag in restore, flag
    assert restore[restore.index("--source-db-instance-identifier") + 1] == "cp-staging-use1-store"
    assert restore[restore.index("--target-db-instance-identifier") + 1] == "cp-staging-use1-store-drill"
    assert restore[restore.index("--vpc-security-group-ids") + 1:restore.index("--vpc-security-group-ids") + 3] == ["sg-1", "sg-2"]
    deletes = [i for i, a in enumerate(aws) if a[:2] == ["rds", "delete-db-instance"]]
    assert deletes and max(deletes) > aws.index(restore)  # always deleted afterwards
    assert all(a[a.index("--db-instance-identifier") + 1] == "cp-staging-use1-store-drill" for a in aws if a[:2] == ["rds", "delete-db-instance"])
    check = next(c for c in fake.calls() if c.get("argv", [])[:1] == ["exec"] and "DRILL_HOST=cp-staging-use1-store-drill.abc.us-east-1.rds.amazonaws.com" in c["argv"])
    assert check["ctx"] == "cp-staging-primary" and "CP_DATABASE_URL" in check["stdin"]
    assert not any("store-use1" in x for c in fake.calls() for x in c.get("argv", []))  # no store URL on a command line
