"""Operator metrics (GET /metrics): read from the regional store, behind their own token, in the
Prometheus text format. The alerts in deploy/monitoring are written against these names."""
import dataclasses
from datetime import timedelta
import re

import pytest
from fastapi.testclient import TestClient

from control_plane import clock, create_app, metrics

TOKEN = "metrics-token"
LINE = re.compile(r'^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\.)*",?)*\})? -?[0-9.eE+-]+$|^.* NaN$')


@pytest.fixture
def mapp(settings):
    metrics._cache.clear()
    return create_app(dataclasses.replace(settings, metrics_token=TOKEN))


def scrape(client) -> dict:
    metrics._cache.clear()
    r = client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200, r.text
    out = {}
    for line in r.text.splitlines():
        if line.startswith("#") or not line:
            continue
        assert LINE.match(line), f"not Prometheus text format: {line!r}"
        name_labels, value = line.rsplit(" ", 1)
        out[name_labels] = float(value)
    return out


def get(m: dict, name: str, **labels) -> float:
    want = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
    key = f"{name}{{{want}}}" if want else name
    return m[key]


def test_metrics_need_their_own_token(client, settings):
    assert client.get("/metrics").status_code == 404  # not configured: not there at all
    with TestClient(create_app(dataclasses.replace(settings, metrics_token=TOKEN))) as c:
        assert c.get("/metrics").status_code == 401
        assert c.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
        # the operator token is not the metrics token
        assert c.get("/metrics", headers={"Authorization": f"Bearer {settings.admin_token}"}).status_code == 401


def test_metrics_describe_the_region(mapp, signup):
    with TestClient(mapp) as c:
        from tests.conftest import Dev

        r = c.post("/v1/signup", json={"email": "m@example.com", "name": "M"})
        dev = Dev(c, r.json())
        mapp.state.controller.run_until_idle(50)
        dev.create_project(run=lambda: mapp.state.controller.run_until_idle(100))
        c.get("/v1/projects", headers=dev.h)
        mapp.state.controller.run_once()  # flushes the SLI counters and writes a heartbeat
        m = scrape(c)
        info = [k for k in m if k.startswith("cp_info{")]
        assert info and 'role="writer"' in info[0]
        assert get(m, "cp_writer_fenced") == 0
        beats = {k: v for k, v in m.items() if k.startswith("cp_controller_last_pass_timestamp_seconds")}
        assert beats and max(beats.values()) > clock.now().timestamp() - 60
        assert get(m, "cp_sli_target", **{"class": "critical"}) == 0.995  # no recovery pair in tests
        assert get(m, "cp_sli_requests_total", **{"class": "critical"}) > 0
        assert get(m, "cp_sli_good_requests_total", **{"class": "critical"}) > 0
        assert get(m, "cp_operations", state="running") == 0
        assert get(m, "cp_operation_oldest_active_age_seconds") == 0
        assert get(m, "cp_operations_finished_total", state="succeeded") >= 2
        assert get(m, "cp_customer_keys", state="sealed") == 0
        assert get(m, "cp_branches_backed_up") >= 1 and get(m, "cp_backups_overdue") == 0
        assert get(m, "cp_projects") >= 1 and get(m, "cp_tenants") >= 1
        assert get(m, "cp_resources", kind="endpoint", state="ready") >= 1


def test_overdue_backups_and_a_stalled_controller_show(mapp):
    """What the alerts look for: a branch whose backups stopped, and a controller that stopped."""
    with TestClient(mapp) as c:
        from tests.conftest import Dev

        dev = Dev(c, c.post("/v1/signup", json={"email": "o@example.com", "name": "O"}).json())
        mapp.state.controller.run_until_idle(50)
        dev.create_project(run=lambda: mapp.state.controller.run_until_idle(100))
        before = scrape(c)
        last_pass = max(v for k, v in before.items() if k.startswith("cp_controller_last_pass_timestamp"))
        clock.advance(3 * 86400)  # three days with no controller: no backups taken, no passes
        try:
            m = scrape(c)
            assert get(m, "cp_backups_overdue") >= 1
            assert clock.now().timestamp() - last_pass > 2 * 86400
        finally:
            clock.reset()


def test_metrics_are_read_from_the_store_and_cached_briefly(mapp, monkeypatch):
    with TestClient(mapp) as c:
        calls = []
        real = metrics.collect
        monkeypatch.setattr(metrics, "collect", lambda p: calls.append(1) or real(p))
        metrics._cache.clear()
        h = {"Authorization": f"Bearer {TOKEN}"}
        assert c.get("/metrics", headers=h).status_code == 200
        assert c.get("/metrics", headers=h).status_code == 200
        assert len(calls) == 1  # the second scrape within CACHE_S is served from the cache


def test_a_standby_reports_metrics_as_a_standby(settings):
    """The recovery region's standby serves nothing until promoted, but it is monitored: /metrics
    answers there and says what it is."""
    app = create_app(dataclasses.replace(settings, metrics_token=TOKEN, standby=True))
    with TestClient(app) as c:
        assert c.get("/v1/projects").status_code == 503  # still serves nothing else
        app.state.controller.run_once()  # a standby's controller does no work, but reports in
        m = scrape(c)
        assert any('role="standby"' in k for k in m if k.startswith("cp_info{"))
        assert any(k.startswith("cp_controller_last_pass_timestamp_seconds{") and 'role="standby"' in k for k in m)


def test_a_customer_key_cutoff_is_not_a_backup_failure(mapp):
    """Found on AWS staging: every guided tour revokes Acme's key for a minute, by design. The
    scheduled backups that came due meanwhile failed ("sealed"), and once a few tours a day had run,
    CPBackupsFailing fired, the monitoring check failed and the recovery region wasn't deployed. A
    sealed branch is not backed up (nor overdue) until the key is back; the failures it did record
    are counted apart from the platform's own."""
    from sqlalchemy import select

    from control_plane.models import Backup, Operation, Resource

    with TestClient(mapp) as c:
        from tests.conftest import Dev

        dev = Dev(c, c.post("/v1/signup", json={"email": "k@example.com", "name": "K"}).json())
        ctl = mapp.state.controller
        ctl.run_until_idle(50)
        dev.create_project(run=lambda: ctl.run_until_idle(100))
        sessions = mapp.state.platform.sessions
        with sessions() as db:
            br = db.scalars(select(Resource).where(Resource.kind == "branch")).first()
            br.observed = {**(br.observed or {}), "sealed": True}
            db.commit()
            br_id = br.id
        clock.advance(3 * 86400)  # backups come due while it is sealed
        try:
            ctl.run_until_idle(100)
            with sessions() as db:
                assert not db.scalars(select(Backup).where(Backup.resource_id == br_id,
                                                           Backup.created_at > clock.now() - timedelta(days=1))).all()
                # Failures recorded before this fix: one for the cutoff, one a real failure.
                proto = db.scalars(select(Backup).where(Backup.resource_id == br_id)).first()
                for klass in ("customer_key_unavailable", "customer_key_unavailable", "customer_key_unavailable",
                              "customer_key_unavailable", "internal"):
                    op = Operation(type="backup.create", state="failed", failure_class=klass, tenant_id=proto.tenant_id)
                    db.add(op)
                    db.flush()
                    db.add(Backup(tenant_id=proto.tenant_id, workspace_id=proto.workspace_id,
                                  project_id=proto.project_id, resource_id=br_id, service=proto.service,
                                  kind="automatic", region=proto.region, state="failed", operation_id=op.id))
                db.commit()
            m = scrape(c)
            assert get(m, "cp_backups_failed_24h") == 1                  # only the platform's own
            assert get(m, "cp_backups_key_unavailable_24h") == 4
            assert get(m, "cp_backups_overdue") == 0                     # a sealed branch isn't overdue
        finally:
            clock.reset()


def test_a_backup_of_a_branch_deleted_meanwhile_is_skipped_not_failed(mapp):
    """Found on AWS staging, still firing CPBackupsFailing after the key-cutoff fix: the canary creates
    a project and deletes it within seconds, every five minutes. Its first automatic backup was
    scheduled while the branch was ready and ran after it was deleted, so it failed: hundreds a day.
    Such a backup is now skipped, and failures already recorded for since-deleted branches don't
    count (no restore depends on them)."""
    from sqlalchemy import select

    from control_plane.models import Backup, Operation, Resource

    with TestClient(mapp) as c:
        from tests.conftest import Dev

        dev = Dev(c, c.post("/v1/signup", json={"email": "d@example.com", "name": "D"}).json())
        ctl = mapp.state.controller
        ctl.run_until_idle(50)
        pid, _ = dev.create_project(run=lambda: ctl.run_until_idle(100))
        sessions = mapp.state.platform.sessions
        clock.advance(2 * 86400)  # a backup comes due
        try:
            with sessions() as db:
                assert ctl._backups(db) >= 1           # scheduled while the branch is ready
                db.commit()
            r = c.delete(f"/v1/projects/{pid}", headers=dev.headers(key="del-1"))
            assert r.status_code == 202, r.text
            ctl.run_until_idle(200)                  # the delete and the backup both run
            with sessions() as db:
                br = db.scalars(select(Resource).where(Resource.project_id == pid,
                                                       Resource.kind == "branch")).first()
                assert br.deleted_at is not None
                states = [b.state for b in db.scalars(select(Backup).where(Backup.resource_id == br.id))]
                assert "failed" not in states, states
                # A failure recorded before this fix, on that since-deleted branch:
                op = Operation(type="backup.create", state="failed", failure_class="internal", tenant_id=br.tenant_id)
                db.add(op)
                db.flush()
                db.add(Backup(tenant_id=br.tenant_id, workspace_id=br.workspace_id, project_id=pid,
                              resource_id=br.id, service=br.service, kind="automatic", region=br.region,
                              state="failed", operation_id=op.id))
                db.commit()
            assert get(scrape(c), "cp_backups_failed_24h") == 0
        finally:
            clock.reset()


def test_a_tenant_being_offboarded_gets_no_new_backups_and_none_overdue(mapp):
    """Found on staging after the failover exercise: the tour's cleanup started offboarding two old
    tour tenants, but the offboarding stalled with their projects suspended. The controller kept
    scheduling hourly backups for them. Acme's key was retired with the offboarding, so every backup
    failed, and CPBackupsOverdue fired for a tenant on its way out. An offboarding tenant's data is
    kept as it is (its existing backups until their retention ends): no new backups start, and
    none are overdue."""
    from sqlalchemy import select

    from control_plane.models import Backup, Tenant

    with TestClient(mapp) as c:
        from tests.conftest import Dev

        dev = Dev(c, c.post("/v1/signup", json={"email": "off@example.com", "name": "O"}).json())
        ctl = mapp.state.controller
        ctl.run_until_idle(50)
        dev.create_project(run=lambda: ctl.run_until_idle(100))
        sessions = mapp.state.platform.sessions
        with sessions() as db:
            before = len(db.scalars(select(Backup)).all())
            t = db.get(Tenant, dev.tenant_id)
            t.state = "offboarding"          # stalled part-way, as on staging
            db.commit()
        clock.advance(5 * 86400)             # well past every plan's backup interval
        try:
            with sessions() as db:
                assert ctl._backups(db) == 0
                db.commit()
                assert len(db.scalars(select(Backup)).all()) == before
            assert get(scrape(c), "cp_backups_overdue") == 0
        finally:
            clock.reset()
