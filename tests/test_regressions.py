"""One test per bug found and fixed while building, named for what went wrong."""
import dataclasses

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select

from control_plane import clock, create_app
from control_plane.models import AuditEvent, Tenant


def test_app_shutdown_releases_its_connection_pools(tmp_path, settings):
    """CI ran out of Postgres connection slots: apps never disposed their pools."""
    app = create_app(dataclasses.replace(settings, database_url=f"sqlite:///{tmp_path}/cp.db",
                                         replica_url=f"sqlite:///{tmp_path}/replica.db",
                                         directory_url=f"sqlite:///{tmp_path}/dir.db"))
    p = app.state.platform
    with TestClient(app) as c:  # lifespan start and stop
        c.post("/v1/signup", json={"email": "pool@x.example", "name": "P"})
        engine = p.sessions.kw["bind"]
        assert engine.pool.checkedin() >= 1  # it really held connections
    assert engine.pool.checkedin() == 0
    assert p.replicator.replica.pool.checkedin() == 0
    assert p.directory.engine.pool.checkedin() == 0


def test_replication_captures_rows_flushed_by_the_commit_itself(tmp_path, settings):
    """before_commit runs before the commit's own flush; rows added just before commit were missed."""
    app = create_app(dataclasses.replace(settings, database_url=f"sqlite:///{tmp_path}/cp.db",
                                         replica_url=f"sqlite:///{tmp_path}/replica.db"))
    with app.state.platform.sessions() as db:
        db.add(Tenant(slug="flush-me", name="F", home_region="us-east-1", plan="free"))
        db.commit()  # no explicit flush before commit
    eng = create_engine(f"sqlite:///{tmp_path}/replica.db")
    with eng.connect() as c:
        assert c.execute(select(Tenant.__table__.c.slug)).scalars().all() == ["flush-me"]
    eng.dispose()


def test_reads_survive_an_unreachable_recovery_store(tmp_path, settings):
    """last_used_at bookkeeping turned every read into a Tier 0 write, so reads failed with the store down."""
    app = create_app(dataclasses.replace(settings, database_url=f"sqlite:///{tmp_path}/cp.db",
                                         replica_url=f"sqlite:///{tmp_path}/replica.db"))
    c = TestClient(app)
    r = c.post("/v1/signup", json={"email": "read@x.example", "name": "R"}).json()
    app.state.controller.run_until_idle()
    app.state.platform.replicator.available = False
    clock.advance(3600)  # well past the once-a-minute bookkeeping interval
    h = {"Authorization": f"Bearer {r['token']}"}
    assert c.get("/v1/workspaces", headers=h).status_code == 200
    assert c.post("/v1/workspaces", json={"name": "x"}, headers=h).status_code == 503  # changes still fail closed


def test_project_policy_update_does_not_clobber_the_audit_decision_field(client, dev, run):
    """The project's policy dict was passed into the audit record's policy-decision column."""
    pid, _ = dev.create_project(run=run)
    assert client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 600}, headers=dev.h).status_code == 200
    with client.app.state.platform.sessions() as db:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "project.update")).one()
    assert isinstance(ev.policy, (str, type(None))) and ev.details["new_policy"]["idle_window_s"] == 600


def test_adding_a_region_never_grants_more_than_the_cap(client, dev, platform, settings):
    """Adding a region granted it a share without shrinking the home region: total > cap."""
    from control_plane.metering import issue_allowances

    client.patch(f"/v1/tenants/{dev.tenant_id}", json={"allowed_regions": ["us-east-1", "us-west-2"]}, headers=dev.h)
    with platform.sessions() as db:
        rows = issue_allowances(db, db.get(Tenant, dev.tenant_id), settings)
        assert abs(sum(r.granted_cu_s for r in rows) - 50 * 3600) < 1e-6


def test_default_workspaces_do_not_count_against_the_workspace_limit(client, dev):
    """Every member's default workspace counted toward max_workspaces, blocking new workspaces."""
    for i in range(4):
        client.post(f"/v1/tenants/{dev.tenant_id}/members", json={"email": f"m{i}@x.example", "name": "m"},
                    headers=dev.h)
    assert client.post("/v1/workspaces", json={"name": "team"}, headers=dev.h).status_code == 201


def test_cancelled_project_create_leaves_no_project(client, dev, run):
    """Cancelling before any step ran marked the project failed, and cleanup then skipped it."""
    op = client.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "c"}, headers=dev.h).json()
    client.post(f"/v1/operations/{op['operation']['id']}:cancel", headers=dev.h)
    run()
    assert client.get("/v1/projects", headers=dev.h).json()["items"] == []
    assert client.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "c"},
                       headers=dev.h).status_code == 202  # the name is free again


def test_break_glass_admin_can_clear_an_identity_impairment(client, admin):
    """With identity impaired every change failed closed, including the admin's call to clear it."""
    assert client.post("/v1/platform/impairments", json={"dependency": "identity", "impaired": True},
                       headers=admin).status_code == 200
    r = client.post("/v1/platform/impairments", json={"dependency": "identity", "impaired": False}, headers=admin)
    assert r.status_code == 200 and r.json()["impaired"] == []


def test_controller_survives_a_secrets_outage(client, dev, run, platform):
    """The gateway sync read secrets and crashed the whole controller pass during a secrets outage."""
    dev.create_project(run=run)
    platform.vault.available = False
    try:
        run()  # must not raise
    finally:
        platform.vault.available = True


def test_engine_rollback_is_not_served_from_the_failed_upgrades_cache(platform):
    """Mercury's per-operation dedupe ignored the target version, so a rollback replayed the failed upgrade."""
    from control_plane.adapters.base import ActionRequest, Snapshot

    m = platform.registry.get("mercury")
    m.broken_versions.add("bad")
    snap = Snapshot("res_" + "e" * 20, "tnt_" + "a" * 20, "wsp_" + "a" * 20, "prj_" + "a" * 20, "res_" + "b" * 20,
                    "mercury", "endpoint", "e", {}, {}, {}, "us-east-1", "shared", 1, 1, {})
    parent = dataclasses.replace(snap, id="res_" + "b" * 20, kind="branch", parent_id="res_" + "c" * 20)
    bad = m.apply(ActionRequest("op_r", "upgrade", snap, parent, "payg", {"to_version": "bad"}))
    good = m.apply(ActionRequest("op_r", "upgrade", snap, parent, "payg", {"to_version": "16.0-cp1"}))
    assert bad.internal_state == "error" and good.internal_state == "available"


def test_platform_operations_use_the_resources_plan(platform):
    """Rollout operations belong to no tenant; working out the plan from the operation crashed."""
    from control_plane.models import Operation, Project
    from control_plane.operations import W

    with platform.sessions() as db:
        t = Tenant(slug="planned", name="p", home_region="us-east-1", plan="payg", paid_opt_in=True)
        db.add(t)
        db.flush()
        from control_plane.models import Resource, Workspace

        w = Workspace(tenant_id=t.id, name="w", owner_id="usr_x")
        db.add(w)
        db.flush()
        p = Project(tenant_id=t.id, workspace_id=w.id, name="p", region="us-east-1", publishable_key="cpp_x" + t.id)
        db.add(p)
        db.flush()
        r = Resource(tenant_id=t.id, workspace_id=w.id, project_id=p.id, service="mercury", kind="endpoint", name="e",
                     region="us-east-1")
        db.add(r)
        db.flush()
        assert W(db, Operation(tenant_id=None, type="rollout.run"), platform).plan_name(r) == "payg"


def test_backup_scheduler_survives_a_failed_point_in_time_base_backup(client, paid_tenant, run, app, platform):
    """Found on the first AWS staging deploy: the controller checked for an earlier automatic
    backup with one request ({slot, resource_id}) but stored another (with backup_id), so seeing the
    same key again raised IdempotencyMismatch, and that aborted the controller's whole pass for every
    tenant. It happens when a journaling branch still needs its base backup after one was submitted,
    e.g. because that backup failed. A failed base backup is retried, at most once an hour."""
    from sqlalchemy import select

    from control_plane import clock
    from control_plane.models import Backup, Operation

    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch", "main")
    assert br["observed"]["pitr_since"]
    ctl = app.state.controller

    def base_ops(db):
        return db.scalars(select(Operation).where(Operation.type == "backup.create",
                                                  Operation.resource_id == br["id"],
                                                  Operation.idempotency_key.like("pitrbase:%"))).all()

    with platform.sessions() as db:
        assert len(base_ops(db)) == 1
        for b in db.scalars(select(Backup).where(Backup.resource_id == br["id"])):
            b.state = "failed"  # the base backup failed: the branch still needs one
        db.commit()
    with platform.sessions() as db:
        ctl._backups(db)  # raised IdempotencyMismatch
        db.commit()
        assert len(base_ops(db)) == 1  # the same hour: no second attempt yet
    clock.advance(3600)
    with platform.sessions() as db:
        assert ctl._backups(db) == 1
        db.commit()
        assert len(base_ops(db)) == 2  # retried
    run()
    with platform.sessions() as db:
        assert ctl._backups(db) == 0  # the retry succeeded: nothing more needed


def test_the_staging_tour_offboards_only_its_own_earlier_tenants(monkeypatch):
    """Found on AWS staging: every tour run left a Dana and an Acme behind, and an Acme whose key the
    test Vault later lost stayed cut off for good. With CP_TOUR_CLEANUP (the staging tour job), the
    tour first offboards tenants an earlier run created, and nothing else."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("tour_under_test", root / "demo/tour.py")
    tour = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tour)

    tenants = [
        {"id": "t1", "slug": "dana-59f086-31b58c", "state": "ready"},
        {"id": "t2", "slug": "acme-a015", "state": "ready"},
        {"id": "t3", "slug": "acme-1524", "state": "suspended"},
        {"id": "t4", "slug": "acme-6ac2", "state": "offboarding"},   # already on its way out
        {"id": "t5", "slug": "acme-corp", "state": "ready"},         # a real tenant: never
        {"id": "t6", "slug": "dana-example-com", "state": "ready"},  # not the tour's pattern
        {"id": "t7", "slug": "canary-1a2b3c", "state": "ready"},
    ]
    offboarded = []

    class Admin:
        def get(self, path):
            assert path == "/v1/tenants"
            return {"items": tenants}

        def request(self, method, path, **kw):
            offboarded.append((method, path, kw.get("idempotency_key")))

    monkeypatch.setattr(tour, "admin", lambda: Admin())
    monkeypatch.delenv("CP_TOUR_CLEANUP", raising=False)
    tour.ch_cleanup()
    assert offboarded == []  # off unless asked: the Mac demo keeps its tenants
    monkeypatch.setenv("CP_TOUR_CLEANUP", "1")
    tour.ch_cleanup()
    assert [p for _, p, _ in offboarded] == ["/v1/tenants/t1:offboard", "/v1/tenants/t2:offboard",
                                             "/v1/tenants/t3:offboard"]
    assert all(m == "POST" and k == f"tour-cleanup-{p.split('/')[3].split(':')[0]}" for m, p, k in offboarded)


def test_operators_list_active_tenants_newest_first(client, signup, run, admin):
    """Found in the staging demo: the operator's tenant list returned every tenant ever created,
    oldest first. A canary creates and offboards one every five minutes, so the list grew without
    bound and buried the tenants that matter. Operators can now ask for active tenants, newest
    first, with a limit, and see how many are active and offboarded."""
    old, gone, new = signup(), signup(), signup()
    r = client.post(f"/v1/tenants/{gone.tenant_id}:offboard", headers=gone.h)
    assert r.status_code == 202, r.text
    run()
    every = client.get("/v1/tenants", headers=admin).json()
    ids = [t["id"] for t in every["items"]]
    assert gone.tenant_id in ids and ids.index(old.tenant_id) < ids.index(new.tenant_id)  # unchanged default
    active = client.get("/v1/tenants", params={"active": "true", "newest": "true"}, headers=admin).json()
    ids = [t["id"] for t in active["items"]]
    assert gone.tenant_id not in ids and ids.index(new.tenant_id) < ids.index(old.tenant_id)
    assert active["counts"]["offboarded"] >= 1 and active["counts"]["active"] >= 2
    one = client.get("/v1/tenants", params={"newest": "true", "limit": 1}, headers=admin).json()
    assert [t["id"] for t in one["items"]] == [new.tenant_id]
    bad = client.get("/v1/tenants", params={"limit": 0}, headers=admin)
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "invalid_request"
    # A tenant still sees only itself, whatever it asks for.
    mine = client.get("/v1/tenants", params={"active": "false"}, headers=old.h).json()["items"]
    assert [t["id"] for t in mine] == [old.tenant_id]


def test_allowance_row_survives_a_tenants_first_connections_racing(client, platform, signup):
    """Two of a tenant's first connections of the month arrive together: both look for its allowance
    row, find none, and insert one. The loser hit the unique constraint and the connection got a 500
    (found by loadtest/capacity.py). Now it uses the row the winner made."""
    from sqlalchemy import select

    from control_plane.metering import allowance_row, period_of
    from control_plane.models import Allowance
    from control_plane import clock

    dev = signup()
    period = period_of(clock.now())
    with platform.sessions() as db:
        winner = allowance_row(db, dev.tenant_id, "test-race-region", period)
        db.commit()
        winner_id = winner.id
    with platform.sessions() as db:
        real_scalars = db.scalars
        calls = {"n": 0}

        class Missed:  # the first lookup ran before the winner committed: it saw nothing
            def first(self):
                return None

        def scalars(stmt, *a, **kw):
            calls["n"] += 1
            return Missed() if calls["n"] == 1 else real_scalars(stmt, *a, **kw)
        db.scalars = scalars
        got = allowance_row(db, dev.tenant_id, "test-race-region", period)
        assert got.id == winner_id
        db.commit()  # the session is still usable: only the savepoint was rolled back
        rows = real_scalars(select(Allowance).where(Allowance.tenant_id == dev.tenant_id,
                                                    Allowance.region == "test-race-region")).all()
        assert len(rows) == 1


def test_a_database_wakes_on_the_express_lane_without_waiting_for_a_pass(client, app, dev, run, admin):
    """A connection to a suspended database starts a resume; the controller's express lane runs
    it on its own (controller.EXPRESS), so the wake doesn't wait for a pass of the sweeps, which at
    250,000 databases on a small store took minutes (loadtest/capacity.py). Other work isn't on it."""
    from control_plane import clock
    from control_plane.controller import EXPRESS

    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")
    creds = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=dev.h).json()
    ctl = app.state.controller
    client.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    assert ctl.express_once() == 0  # a suspend is not express work: it waits for a pass
    run()
    assert dev.one(pid, "endpoint")["state"] == "suspended"

    body = {"endpoint_id": ep["id"], "user": creds["user"], "password": creds["password"]}
    r = client.post("/v1/dataplane/connect", json=body, headers=admin)
    assert r.status_code == 202 and r.json()["status"] == "resuming"
    for _ in range(20):  # the express lane alone: no ctl.run_once()
        ctl.express_once()
        r = client.post("/v1/dataplane/connect", json=body, headers=admin)
        if r.status_code == 200:
            break
        clock.advance(1)
    assert r.status_code == 200 and r.json()["status"] == "ready"
    assert dev.one(pid, "endpoint")["state"] == "ready"
    assert {"resource.resume", "project.resume"} == set(EXPRESS)


def test_the_gateway_sync_reads_only_changed_endpoints_and_still_sees_every_change(client, app, dev, run, platform):
    """At 250,000 databases, reading every endpoint for each gateway sync took seconds a pass
    (loadtest/capacity.py). Syncs between full ones now read only endpoints changed lately (an index
    on resources (kind, updated_at)); a suspend, a resume and a deletion still reach the gateway."""
    from control_plane import clock
    from control_plane.gateway import _MARKS

    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")
    gw = platform.gateway
    assert gw.endpoints[ep["id"]].state == "ready"
    full_at = _MARKS[id(platform)]["full_at"]
    assert full_at is not None

    client.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    clock.advance(5)
    run()
    assert gw.endpoints[ep["id"]].state == "suspended"
    client.post(f"/v1/projects/{pid}:resume", headers=dev.h)
    clock.advance(5)
    run()
    assert gw.endpoints[ep["id"]].state == "ready"
    assert _MARKS[id(platform)]["full_at"] == full_at  # every one of those syncs was incremental

    client.delete(f"/v1/projects/{pid}", headers=dev.h)
    clock.advance(5)
    run()
    assert ep["id"] not in gw.endpoints
    clock.advance(platform.settings.gateway_full_sync_every_s + 1)
    run()
    assert _MARKS[id(platform)]["full_at"] > full_at  # and a full one still comes round


def test_an_idle_suspended_database_is_not_backed_up_again_until_it_is_used(client, paid_tenant, run, app, platform):
    """Found by the capacity test on staging: every automatic backup interval (hourly on paid plans)
    the controller submitted a backup for each of 250,000 databases, though almost all of them had
    been suspended since their last backup and could not have changed. A database whose computes have
    all been suspended since its last good backup is skipped; once it is used again it is backed up."""
    from sqlalchemy import select

    from control_plane import clock
    from control_plane.models import Operation

    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch", "main")
    ctl = app.state.controller
    client.post(f"/v1/projects/{pid}:suspend", headers=corp.h)
    run()
    assert corp.one(pid, "endpoint")["state"] == "suspended"
    clock.advance(10)
    r = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]},
                    headers=corp.headers(key="manual-after-suspend"))  # taken after the suspend
    assert r.status_code == 202, r.text
    run()

    def autos(db):
        return len(db.scalars(select(Operation).where(Operation.type == "backup.create",
                                                      Operation.resource_id == br["id"],
                                                      Operation.idempotency_key.like("autobackup:%"))).all())

    for _ in range(3):  # three intervals idle: no new backups
        clock.advance(3600 + 10)
        with platform.sessions() as db:
            before = autos(db)
            assert ctl._backups(db) == 0
            db.commit()
            assert autos(db) == before
    from control_plane.metrics import _backups_overdue

    with platform.sessions() as db:  # nor is it reported overdue (cp_backups_overdue, BackupsOverdue)
        assert _backups_overdue(platform, db, clock.now())[0] == 0
    client.post(f"/v1/projects/{pid}:resume", headers=corp.h)
    run()
    clock.advance(3600 + 10)
    with platform.sessions() as db:
        assert ctl._backups(db) == 1  # used again: back on its schedule
        db.commit()


def test_automatic_backups_start_at_most_a_set_number_a_sweep_longest_waiting_first(client, paid_tenant, run, app,
                                                                                    platform):
    """A fleet that comes due all at once (a migration, an outage, the hourly interval) is caught up
    over several sweeps, so the store isn't flooded (CP_BACKUP_MAX_PER_SWEEP)."""
    from sqlalchemy import select

    from control_plane import clock
    from control_plane.models import Operation

    corp = paid_tenant()
    pids = [corp.create_project(f"app{i}", run=run)[0] for i in range(3)]
    ctl = app.state.controller

    def autos(db):
        return {o.id: o.project_id for o in db.scalars(select(Operation).where(
            Operation.type == "backup.create", Operation.idempotency_key.like("autobackup:%")))}

    with platform.sessions() as db:
        earlier = autos(db)
    clock.advance(3600 + 10)
    ctl.p.settings = dataclasses.replace(ctl.p.settings, backup_max_per_sweep=1)
    for _ in range(3):
        with platform.sessions() as db:
            assert ctl._backups(db) == 1
            db.commit()
    with platform.sessions() as db:
        seen = [p for i, p in autos(db).items() if i not in earlier]
    assert sorted(seen) == sorted(pids)  # each database once, over three sweeps
    with platform.sessions() as db:
        assert ctl._backups(db) == 0


def test_placing_a_wake_reads_the_running_computes_once(client, dev, run, app, platform):
    """Found by the capacity test at 250,000 databases: choosing a host for a wake read every
    resource once per host (11 reads, 3.6 s a wake on a local store), filtering on current_cu > 0
    with no index for it. Now one read, over a partial index of the running computes only."""
    from sqlalchemy import event, inspect, select

    from control_plane.models import Resource

    pid, _ = dev.create_project(run=run)
    cap = platform.capacity
    assert cap.hosts > 1
    with platform.sessions() as db:
        ep = db.scalars(select(Resource).where(Resource.project_id == pid, Resource.kind == "endpoint")).one()
        ep.placement = {}  # no current host: a fresh placement
        bind = db.get_bind()
        seen = []
        listener = lambda *a: seen.append(a[2])  # noqa: E731
        event.listen(bind, "before_cursor_execute", listener)
        try:
            host = cap._pick_host(db, ep, None, None, "substrate")
        finally:
            event.remove(bind, "before_cursor_execute", listener)
        assert host and len([s for s in seen if "FROM resources" in s]) == 1
        names = {i["name"] for i in inspect(bind).get_indexes("resources")}
        assert "ix_resources_running" in names
        db.rollback()


def test_two_processes_metering_one_compute_bill_each_second_once(client, dev, run, platform):
    """Found by the capacity test on staging: the API (a connect, a load report) and the controller
    (its pass, its express lane) meter the same running compute. Both read the same metered_until,
    so both billed the overlap, or, at the same instant, collided on the usage event's id
    (usage_events_event_id_key) and failed the controller's pass. Now the interval is claimed with
    a compare-and-set: the one that loses bills nothing."""
    from sqlalchemy import func, select

    from control_plane import clock
    from control_plane.models import Resource, UsageEvent

    pid, _ = dev.create_project(run=run)
    ep_id = dev.one(pid, "endpoint")["id"]
    with platform.sessions() as db:
        platform.meter(db, db.get(Resource, ep_id))
        db.commit()
    clock.advance(60)

    def billed(db):
        return db.scalar(select(func.coalesce(func.sum(UsageEvent.quantity), 0.0))
                         .where(UsageEvent.resource_id == ep_id))

    with platform.sessions() as a, platform.sessions() as b:
        before = billed(a)
        ra, rb = a.get(Resource, ep_id), b.get(Resource, ep_id)  # both read the same metered_until
        assert ra.metered_until == rb.metered_until
        first = platform.meter(b, rb)
        b.commit()
        second = platform.meter(a, ra)  # the other process, a moment later, same reading
        a.commit()
    with platform.sessions() as db:
        assert first > 0 and second == 0
        assert round(billed(db) - before, 6) == round(first, 6)  # the minute billed once



def test_metering_never_moves_backwards_or_bills_a_second_twice(client, dev, run, platform):
    """Threat-model review: a meter with an earlier `until` (a pod whose clock is behind, a cut at
    an earlier time) wrote metered_until back, and the next meter billed the overlap again."""
    from sqlalchemy import func, select

    from control_plane import clock
    from control_plane.models import Resource, UsageEvent

    pid, _ = dev.create_project(run=run)
    ep_id = dev.one(pid, "endpoint")["id"]
    with platform.sessions() as db:
        platform.meter(db, db.get(Resource, ep_id))
        db.commit()
        start = db.get(Resource, ep_id).metered_until
        before = db.scalar(select(func.coalesce(func.sum(UsageEvent.quantity), 0.0))
                           .where(UsageEvent.resource_id == ep_id))
        cu = db.get(Resource, ep_id).current_cu
    clock.advance(100)
    with platform.sessions() as db:
        platform.meter(db, db.get(Resource, ep_id))  # bills 100 s
        db.commit()
    with platform.sessions() as db:
        assert platform.meter(db, db.get(Resource, ep_id), until=start) == 0.0  # stale: bills nothing
        db.commit()
    with platform.sessions() as db:
        assert db.get(Resource, ep_id).metered_until > start  # the mark stayed where it was
    clock.advance(10)
    with platform.sessions() as db:
        platform.meter(db, db.get(Resource, ep_id))
        db.commit()
        total = db.scalar(select(func.coalesce(func.sum(UsageEvent.quantity), 0.0))
                          .where(UsageEvent.resource_id == ep_id)) - before
    assert cu > 0 and cu * 110 <= total < cu * 111  # 110 s billed once (plus the test's own run time), not 210

def test_sli_counters_from_several_processes_add_up_without_colliding(platform):
    """Found by the capacity test on staging: two API processes flushing the same minute both
    inserted the row (uq_sli_minute) or, updating rows in different orders, deadlocked. Each row
    is now one atomic insert-or-add, in a fixed order."""
    from sqlalchemy import select

    from control_plane.models import SliCounter
    from control_plane.sli import SliRecorder

    recorders = [SliRecorder("us-east-1") for _ in range(2)]
    for r in recorders:
        r.observe("/v1/projects", "GET", 200, 10)
        r.observe("/v1/usage", "GET", 500, 10)
    for r in recorders:
        with platform.sessions() as db:
            r.flush(db)
            db.commit()
    with platform.sessions() as db:
        rows = {row.function_class: (row.total, row.good) for row in db.scalars(select(SliCounter))}
    assert rows == {"critical": (2, 2), "standard": (2, 0)}


def test_wakes_over_a_tenants_resume_limit_wait_their_turn_instead_of_failing(client, paid_tenant, run, app,
                                                                              platform, admin, monkeypatch):
    """Found by the capacity test on staging (9 of 922 wakes timed out at 400 running databases): a
    wake counted itself against its tenant's concurrent-resume limit, so the last one in refused
    itself, and a refused wake went back to suspended and to the end of the line, where it could
    lose for minutes. A wake already accepted now counts only the wakes ahead of it and, over the
    limit, waits for a slot in arrival order."""
    import dataclasses

    from control_plane import clock, plans
    from control_plane.models import Resource

    corp = paid_tenant()
    pids = [corp.create_project(f"w{i}", run=run)[0] for i in range(3)]
    eps = [corp.one(p, "endpoint")["id"] for p in pids]
    creds = [client.post(f"/v1/projects/{p}/resources/{e}/credentials:reveal", headers=corp.h).json()
             for p, e in zip(pids, eps)]
    for p in pids:
        client.post(f"/v1/projects/{p}:suspend", headers=corp.h)
    run()
    ctl = app.state.controller
    body = [{"endpoint_id": e, "user": c["user"], "password": c["password"]} for e, c in zip(eps, creds)]
    for b in body:  # three wakes accepted while the limit allows them
        clock.advance(1)
        assert client.post("/v1/dataplane/connect", json=b, headers=admin).status_code == 202
    monkeypatch.setitem(plans.PLANS, "payg", dataclasses.replace(plans.PLANS["payg"], max_concurrent_resumes=1))
    order = []
    for _ in range(30):  # the express lane alone
        ctl.express_once()
        with platform.sessions() as db:
            for e in eps:
                if e not in order and db.get(Resource, e).state == "ready":
                    order.append(e)
            assert all(db.get(Resource, e).state in ("resuming", "ready") for e in eps)  # none refused
        if len(order) == 3:
            break
        clock.advance(1)
    assert order == eps  # every wake finished, in the order it arrived


def test_a_load_report_cancelled_by_a_deadlock_starts_again(client, dev, run, platform, monkeypatch, admin):
    """Found by the capacity test at 800 running databases: a load report (/v1/dataplane/activity)
    meters and resizes its compute, locking its row and its tenant's allowance, while the
    controller's metering pass takes the same rows for the tenant's other computes in its own order.
    Postgres cancelled one with a deadlock, and the report failed with a 500. It now starts again."""
    import psycopg
    from sqlalchemy.exc import OperationalError

    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")
    real, calls = platform.meter, []

    def meter(db, res, until=None):
        calls.append(res.id)
        if len(calls) == 1:  # the first attempt loses the deadlock
            raise OperationalError("UPDATE resources", {}, psycopg.errors.DeadlockDetected("deadlock detected"))
        return real(db, res, until)

    monkeypatch.setattr(platform, "meter", meter)
    r = client.post("/v1/dataplane/activity", json={"endpoint_id": ep["id"], "load_cu": 0.5}, headers=admin)
    assert r.status_code == 200, r.text
    assert calls == [ep["id"], ep["id"]]  # tried again once


def _many_projects(platform, pid: str, n: int) -> list[str]:
    """n more projects in the store beside `pid`, made by copying its row (creating them through the
    API would provision n databases)."""
    from datetime import timedelta

    from control_plane import clock
    from control_plane.models import Project

    ids = []
    with platform.sessions() as db:
        src = db.get(Project, pid)
        cols = {c.name: getattr(src, c.name) for c in Project.__table__.columns}
        for i in range(n):
            new = dict(cols, id=f"prj_page{i:05d}{pid[-8:]}", name=f"p{i:05d}", uniq_key=f"p{i:05d}",
                       publishable_key=f"{cols['publishable_key']}_{i}",
                       created_at=clock.now() + timedelta(seconds=i // 3))  # some share a timestamp
            db.add(Project(**new))
            ids.append(new["id"])
        db.commit()
    return ids


def test_the_project_list_comes_a_page_at_a_time_and_the_pages_hold_every_project_once(client, dev, run, platform):
    """Found by the capacity test: listing a tenant's 19,900 projects in one response took 8 s. The
    list is now a page at a time (100 by default, at most 500), oldest first, with a cursor to the
    next page; following the cursors gives every project exactly once."""
    pid, _ = dev.create_project(run=run)
    _many_projects(platform, pid, 250)
    first = client.get("/v1/projects", headers=dev.h).json()
    assert len(first["items"]) == 100 and first["next_cursor"]
    seen, cursor, pages = [], None, 0
    while True:
        r = client.get("/v1/projects", params={"limit": 70, **({"cursor": cursor} if cursor else {})}, headers=dev.h)
        assert r.status_code == 200, r.text
        page = r.json()
        seen += [p["id"] for p in page["items"]]
        pages += 1
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert pages == 4 and len(seen) == len(set(seen)) == 251  # 70 + 70 + 70 + 41, none twice
    assert client.get("/v1/projects", params={"limit": 501}, headers=dev.h).status_code == 422
    assert client.get("/v1/projects", params={"limit": 0}, headers=dev.h).status_code == 422
    assert client.get("/v1/projects", params={"cursor": "not-ours"}, headers=dev.h).status_code == 422


def test_a_member_pages_through_only_the_projects_granted_to_them(client, dev, run, platform):
    """Without a tenant-wide grant some projects are hidden; a page is still full and the cursor
    still reaches the end."""
    from tests.conftest import auth

    pid, _ = dev.create_project(run=run)
    ids = _many_projects(platform, pid, 30)
    member = client.post(f"/v1/tenants/{dev.tenant_id}/members", json={"email": "m@x.example", "name": "M"},
                         headers=dev.h).json()
    granted = ids[::3]  # every third
    for p in granted:
        assert client.post(f"/v1/projects/{p}/grants", json={"principal_id": member["principal"]["id"], "role": "viewer"},
                           headers=dev.h).status_code in (200, 201)
    seen, cursor = [], None
    while True:
        page = client.get("/v1/projects", params={"limit": 4, **({"cursor": cursor} if cursor else {})},
                          headers=auth(member["token"])).json()
        assert len(page["items"]) <= 4
        seen += [p["id"] for p in page["items"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert sorted(seen) == sorted(granted)


def test_a_members_cursor_never_names_a_project_hidden_from_them(client, dev, run, platform):
    """Threat-model review: the cursor was built from the last project scanned, which could be one
    the member can't see; decoded, it gave that project's id and creation time."""
    import base64

    from tests.conftest import auth

    pid, _ = dev.create_project(run=run)
    ids = _many_projects(platform, pid, 30)
    member = client.post(f"/v1/tenants/{dev.tenant_id}/members", json={"email": "c@x.example", "name": "C"},
                         headers=dev.h).json()
    granted = set(ids[::3])
    for p in granted:
        client.post(f"/v1/projects/{p}/grants", json={"principal_id": member["principal"]["id"], "role": "viewer"},
                    headers=dev.h)
    cursor, named = None, []
    while True:
        page = client.get("/v1/projects", params={"limit": 2, **({"cursor": cursor} if cursor else {})},
                          headers=auth(member["token"])).json()
        cursor = page["next_cursor"]
        if not cursor:
            break
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        named.append(raw.split("|", 1)[1])
    assert named and set(named) <= granted


def test_a_tampered_cursor_is_refused_not_a_server_error(client, dev, run):
    """Threat-model review: an edge date with an offset overflowed converting to UTC inside the
    query (a 500); an id with a NUL or other characters reached the database."""
    import base64

    dev.create_project(run=run)
    for raw in ("0001-01-01T00:00:00+14:00|prj_x", "9999-12-31T23:59:59-14:00|prj_x",
                "2026-01-01T00:00:00+00:00|prj_\x00x", "2026-01-01T00:00:00+00:00|' or 1=1 --"):
        c = base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")
        r = client.get("/v1/projects", params={"cursor": c}, headers=dev.h)
        assert r.status_code == 422, (raw, r.status_code, r.text)


def test_the_sdk_and_cli_still_list_every_project(client, dev, run, platform, tmp_path, monkeypatch):
    """The SDK's projects.list() and `cpctl projects list` follow the pages, so they still return
    every project (here 521: more than the largest page, 500)."""
    import io
    import json

    from control_plane import cli
    from control_plane.sdk import Client

    pid, _ = dev.create_project(run=run)
    _many_projects(platform, pid, 520)
    sdk = Client("http://testserver", dev.token)
    sdk.http.close()
    sdk.http = client  # the SDK against the test app; its own headers, sent per request below
    monkeypatch.setattr(client, "headers", client.headers.copy())
    client.headers.update({"Authorization": f"Bearer {dev.token}", "X-Client": "sdk"})
    assert len({p["id"] for p in sdk.projects.list()}) == 521
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "cfg.json")
    out = io.StringIO()
    assert cli.run(["--token", dev.token, "projects", "list"], client=client, out=out) == 0
    assert len({p["id"] for p in json.loads(out.getvalue())["items"]}) == 521
