"""Regional state and recovery: HA-05, REC-01, HA-01 (global layer), store tiers.

An in-process region pair: the us-east-1 control plane writes its own store and, synchronously,
the recovery store in us-west-2; a standby control plane in us-west-2 runs against that recovery
store. Engines (the data plane) are shared, because they outlive a control-plane loss."""
import dataclasses
from datetime import datetime, timedelta, timezone
import os
import time
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text

from control_plane import clock, create_app
from control_plane.app import default_adapters
from control_plane.crypto import Vault
from control_plane.db import Base
from control_plane.operations import SimulatedCrash
from control_plane.tiers import STORES, TIER0
from tests.conftest import ADMIN, Dev, auth


PG = os.environ.get("CP_TEST_REGION_PG", "")  # e.g. postgresql+psycopg://postgres@localhost:5432


def _pg_db(name: str) -> str:
    eng = create_engine(f"{PG}/postgres", isolation_level="AUTOCOMMIT")
    with eng.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        c.execute(text(f'CREATE DATABASE "{name}"'))
    eng.dispose()
    return f"{PG}/{name}"


class Pair:
    def __init__(self, tmp_path, settings):
        self.paths = {k: tmp_path / f"{k}.db" for k in ("primary", "replica", "directory")}
        url = {k: f"sqlite:///{v}" for k, v in self.paths.items()}
        if PG:  # the same pair on real Postgres stores
            url = {k: _pg_db(f"cp_region_{k}") for k in self.paths}
        self.adapters = default_adapters(settings, Vault(settings.master_key))
        base = dataclasses.replace(settings, directory_url=url["directory"], recovery_region="us-west-2")
        self.a_settings = dataclasses.replace(base, database_url=url["primary"], replica_url=url["replica"])
        self.b_settings = dataclasses.replace(base, database_url=url["replica"], standby=True)
        self.a = create_app(self.a_settings, adapters=self.adapters)
        # The data plane (engines and the gateway) outlives the control plane: both share it.
        self.b = create_app(self.b_settings, adapters=self.adapters, gateway=self.a.state.platform.gateway)
        self.ca, self.cb = TestClient(self.a), TestClient(self.b)
        self.url = url

    def run_a(self):
        self.a.state.controller.run_until_idle()

    def run_b(self):
        self.b.state.controller.run_until_idle()

    def signup(self):
        r = self.ca.post("/v1/signup", json={"email": f"{uuid.uuid4().hex[:6]}@x.example", "name": "D"},
                         headers={"Idempotency-Key": uuid.uuid4().hex})
        assert r.status_code == 202, r.text
        self.run_a()
        return Dev(self.ca, r.json())

    def promote(self):
        t0 = time.perf_counter()
        r = self.cb.post("/v1/platform/failover:promote", json={"served_by": "us-west-2"}, headers=auth(ADMIN))
        assert r.status_code == 200, r.text
        return r.json(), time.perf_counter() - t0


@pytest.fixture
def pair(tmp_path, settings):
    return Pair(tmp_path, settings)


def _rows(url, tables):
    eng = create_engine(url)
    out = {}
    with eng.connect() as c:
        for name in tables:
            t = Base.metadata.tables[name]
            out[name] = {tuple(r[col.name] for col in t.primary_key.columns): dict(r)
                         for r in c.execute(select(t)).mappings()}
    eng.dispose()
    return out


def test_every_store_has_a_tier_owner_replication_and_test():
    """HA-05: every control-plane store is assigned a recovery tier, owner, replication method and test."""
    assert set(Base.metadata.tables) == set(STORES)
    assert all(s.owner and s.replication and s.test for s in STORES.values())
    assert {"tenants", "credentials", "role_bindings", "projects", "resources", "operations",
            "idempotency_keys", "usage_events", "allowances"} <= TIER0


def test_standby_serves_nothing_until_promoted(pair):
    r = pair.cb.get("/v1/projects", headers=auth("anything"))
    assert r.status_code == 503 and r.json()["error"]["code"] == "standby"
    assert pair.cb.get("/healthz").status_code == 200


def test_region_loss_keeps_every_confirmed_tier0_write(pair):
    """HA-05, REC-01 + release gate 'recovery': lose a region with operations in flight. Tier 0
    recovers within 60 s of failover starting, every confirmed write present, one writer per resource,
    in-flight operations complete once."""
    dev = pair.signup()
    pid, _ = dev.create_project("shop", run=pair.run_a)
    enable = pair.ca.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.h)
    assert enable.status_code == 202  # confirmed, not yet run: in flight when the region is lost
    in_flight = enable.json()["operation"]["id"]
    # Every committed (confirmed) Tier 0 row is already in the recovery store.
    primary, replica = _rows(pair.url["primary"], TIER0), _rows(pair.url["replica"], TIER0)
    for table in TIER0:
        missing = set(primary[table]) - set(replica[table])
        assert not missing, (table, missing)
        for pk, row in primary[table].items():
            assert replica[table][pk] == row, (table, pk)
    # Lose us-east-1. Fail over to us-west-2.
    report, seconds = pair.promote()
    assert seconds < 60 and report["epoch"] == 2 and in_flight in report["in_flight_operations"]
    # The same credentials work against the recovery region; state is intact.
    p = pair.cb.get(f"/v1/projects/{pid}", headers=dev.h)
    assert p.status_code == 200 and p.json()["state"] == "ready"
    pair.run_b()
    op = pair.cb.get(f"/v1/operations/{in_flight}", headers=dev.h).json()
    assert op["state"] == "succeeded"
    auth_creates = [c for c in pair.b.state.platform.registry.get("auth").calls if c[2] == "create"]
    assert len(auth_creates) == 1  # one effect
    # The old writer is fenced: it cannot confirm another write, and its controller stops.
    r = pair.ca.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    assert r.status_code == 503 and r.json()["error"]["code"] == "fenced"
    assert pair.a.state.controller.run_once() == 0
    # The global directory now points this tenant at us-west-2.
    d = pair.cb.get(f"/v1/directory/tenants/{dev.tenant_id}", headers=dev.h).json()
    assert d["home_region"] == "us-east-1" and d["active_region"] == "us-west-2"
    # And the recovered region accepts new writes.
    assert pair.cb.post(f"/v1/projects/{pid}/services", json={"service": "storage"}, headers=dev.h).status_code == 202


def test_operation_interrupted_mid_step_completes_once_after_failover(pair):
    """REC-01: simulate a region failure with an operation in flight: the recovery region resumes it
    once, the old writer is fenced, and confirmed Tier 0 records survive."""
    dev = pair.signup()
    r = pair.ca.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "mid"},
                     headers=dev.headers(key="mid-1"))
    op_id, pid = r.json()["operation"]["id"], r.json()["project"]["id"]
    fired = []

    def hook(op, name):
        if name == "create_endpoint" and not fired:
            fired.append(name)
            raise SimulatedCrash(name)
    pair.a.state.controller.engine.fault_hook = hook
    with pytest.raises(SimulatedCrash):
        pair.run_a()
    pair.promote()
    pair.run_b()
    assert pair.cb.get(f"/v1/operations/{op_id}", headers=dev.h).json()["state"] == "succeeded"
    eps = [x for x in pair.cb.get(f"/v1/projects/{pid}/resources", params={"kind": "endpoint"},
                                  headers=dev.h).json()["items"]]
    assert len(eps) == 1 and eps[0]["state"] == "ready"
    # A retry of the original request, now against the recovery region, returns the same operation.
    again = pair.cb.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "mid"},
                         headers=dev.headers(key="mid-1"))
    assert again.json()["operation"]["id"] == op_id and again.json()["replayed"] is True


def test_recovery_store_unreachable_fails_closed(pair):
    """HA-05: a Tier 0 write is confirmed only once durable in the recovery region. If it can't be,
    the change is refused and nothing is committed in the primary either."""
    dev = pair.signup()
    pair.a.state.platform.replicator.replica.dispose()
    pair.a.state.platform.replicator.replica = create_engine("sqlite:////nonexistent/dir/replica.db")
    r = pair.ca.post("/v1/workspaces", json={"name": "never"}, headers=dev.h)
    assert r.status_code >= 500 and "not confirmed" in r.json()["error"]["message"]
    names = [w["name"] for w in pair.ca.get("/v1/workspaces", headers=dev.h).json()["items"]]
    assert "never" not in names


def test_tier1_shipping_within_rpo(pair):
    """HA-05: Tier 1 stores ship asynchronously and recover losing at most 1 minute."""
    dev = pair.signup()
    dev.create_project("p", run=pair.run_a)
    pair.run_a()  # a controller pass ships Tier 1
    a_audit = _rows(pair.url["primary"], ["audit_events"])["audit_events"]
    b_audit = _rows(pair.url["replica"], ["audit_events"])["audit_events"]
    assert set(a_audit) == set(b_audit)
    state = pair.ca.get("/v1/platform/regional-state", headers=auth(ADMIN)).json()
    assert state["role"] == "writer" and state["has_recovery_pair"]
    assert all(lag < 60 for lag in state["shipping_lag_s"].values())
    assert state["last_tier0_sync_ms"] is not None


def test_tier2_rebuilt_or_shipped(pair):
    """HA-05: Tier 2 is rebuilt from its authoritative source on promotion (ledger from usage)."""
    dev = pair.signup()
    pid, _ = dev.create_project("p", run=pair.run_a)
    clock.advance(120)
    pair.run_a()
    usage_a = pair.ca.get(f"/v1/projects/{pid}/usage", headers=dev.h).json()
    report, _ = pair.promote()
    assert report["rebuilt"]["ledger_entries"] > 0
    usage_b = pair.cb.get(f"/v1/projects/{pid}/usage", headers=dev.h).json()
    assert usage_a["lines"] == usage_b["lines"]


def test_global_layer_outage_does_not_affect_existing_tenants(pair):
    """HA-01, HA-06: a global-layer outage doesn't reduce a healthy region's availability for existing
    tenants; new sign-ups fail closed until it returns."""
    dev = pair.signup()
    pair.a.state.platform.directory.available = False
    pid, _ = dev.create_project("still-works", run=pair.run_a)
    assert pair.ca.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "ready"
    r = pair.ca.post("/v1/signup", json={"email": "new@x.example", "name": "N"})
    assert r.status_code == 503 and r.json()["error"]["retryable"]
    assert "global directory" in r.json()["error"]["message"]
    pair.a.state.platform.directory.available = True
    assert pair.ca.post("/v1/signup", json={"email": "new@x.example", "name": "N"}).status_code == 202


def test_names_are_globally_unique_across_regions(pair, settings):
    """CX-07: a name held in another region is refused like any unavailable name."""
    pair.ca.post("/v1/signup", json={"email": "a@x.example", "name": "A", "tenant_slug": "acme"})
    west = create_app(dataclasses.replace(settings, region="us-west-2", database_url=f"sqlite:///{pair.paths['primary'].parent}/west.db",
                                          directory_url=pair.url["directory"]))
    r = TestClient(west).post("/v1/signup", json={"email": "b@x.example", "name": "B", "tenant_slug": "acme",
                                                 "region": "us-west-2"})
    assert r.status_code == 409 and r.json()["error"]["message"] == "that name is unavailable"


def test_rebuild_region_from_release(tmp_path, settings):
    """REC-02: rebuild a lost regional target and reconcile an in-flight operation and its billable
    effect; produce the release digest, recovery time and a confirmed-write comparison."""
    from control_plane.rebuild import rebuild, release_digest
    from control_plane.models import LedgerEntry

    lost = f"sqlite:///{tmp_path}/lost.db"
    adapters = default_adapters(settings, Vault(settings.master_key))
    app = create_app(dataclasses.replace(settings, database_url=lost), adapters=adapters)
    c = TestClient(app)
    r = c.post("/v1/signup", json={"email": "r@x.example", "name": "R"})
    app.state.controller.run_until_idle()
    dev = Dev(c, r.json())
    pid, _ = dev.create_project("kept", run=app.state.controller.run_until_idle)
    clock.advance(300)
    app.state.controller.run_until_idle()
    inflight = c.post(f"/v1/projects/{pid}/services", json={"service": "analytics"}, headers=dev.h).json()["operation"]["id"]
    target = f"sqlite:///{tmp_path}/rebuilt.db"
    report = rebuild(lost, target, settings)
    assert report["release_digest"] == release_digest() and len(report["release_digest"]) == 64
    assert report["confirmed_writes_match"] is True and report["recovery_time_s"] < 60
    assert inflight in report["in_flight_operations"]
    # Bring the rebuilt region up: the in-flight operation completes once; one billing effect per event.
    app2 = create_app(dataclasses.replace(settings, database_url=target), adapters=adapters)
    c2 = TestClient(app2)
    assert c2.get("/healthz").json()["release_digest"] == report["release_digest"]
    app2.state.controller.run_until_idle()
    assert c2.get(f"/v1/operations/{inflight}", headers=dev.h).json()["state"] == "succeeded"
    with app2.state.platform.sessions() as db:
        ids = db.scalars(select(LedgerEntry.event_id).where(LedgerEntry.tenant_id == dev.tenant_id)).all()
    assert ids and len(ids) == len(set(ids))
    usage_before = c.get(f"/v1/projects/{pid}/usage", headers=dev.h).json()["lines"]
    usage_after = c2.get(f"/v1/projects/{pid}/usage", headers=dev.h).json()["lines"]
    assert usage_before == usage_after


def test_new_revocation_after_failover_is_enforced_within_bound(pair):
    """HA-03: after failover, a new revocation is accepted and enforced within the same bound."""
    from control_plane.gateway import REVOCATION_BOUND_S

    dev = pair.signup()
    pid, _ = dev.create_project("p", run=pair.run_a)
    ep = pair.ca.get(f"/v1/projects/{pid}/resources", params={"kind": "endpoint"}, headers=dev.h).json()["items"][0]["id"]
    creds = pair.ca.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=dev.h).json()
    pair.run_a()  # state pushed to the shared gateway
    gw = pair.a.state.platform.gateway
    session = gw.connect(ep, creds["user"], creds["password"])["session_id"]
    pair.promote()
    t0 = clock.now()
    assert pair.cb.post(f"/v1/projects/{pid}/resources/{ep}:rotate-credentials", headers=dev.h).status_code == 202
    pair.run_b()
    assert session in gw.enforce() and (clock.now() - t0).total_seconds() <= REVOCATION_BOUND_S


def test_a_confirmed_change_costs_few_round_trips_to_the_recovery_region(pair):
    """Found on AWS staging: the synchronous Tier 0 write sent one or two statements per changed row,
    each a round trip to the recovery region (~65 ms us-east-1 -> us-west-2), so deleting a project
    took ~600 ms against a 500 ms target. Rows are now written in one statement per table."""
    from sqlalchemy import event

    dev = pair.signup()
    pids = [dev.create_project(f"p{i}", run=pair.run_a)[0] for i in range(2)]
    engine = pair.a.state.platform.replicator.replica
    sent = []

    def count(conn, cursor, statement, params, context, executemany):
        sent.append(statement.split()[0].upper())

    event.listen(engine, "before_cursor_execute", count)
    try:
        r = pair.ca.delete(f"/v1/projects/{pids[0]}", headers=dev.headers(key=uuid.uuid4().hex))
        assert r.status_code == 202, r.text
    finally:
        event.remove(engine, "before_cursor_execute", count)
    tables = {t for t in pair.a.state.platform.replicator.last_tables}
    # the fence, then one statement per changed table (and one per table with deletions)
    assert len(sent) <= 1 + 2 * len(tables), (len(sent), sorted(tables), sent)
    # and what was confirmed is in the recovery store
    rows = _rows(pair.url["replica"], ["projects"])["projects"]
    assert rows[(pids[0],)]["state"] == "deleting"


def test_seeding_a_brand_new_deployment_has_nothing_to_copy(tmp_path, settings):
    """A first deploy (both stores just created) seeds before the writer's control plane has
    migrated its store: there is nothing to copy, and --if-empty says so instead of failing on
    the first missing table. The standby's store is left untouched."""
    from sqlalchemy import create_engine, inspect

    from control_plane.seed import NotEmpty, NothingToCopy, seed_recovery

    writer, standby = f"sqlite:///{tmp_path}/writer.db", f"sqlite:///{tmp_path}/standby.db"
    directory = f"sqlite:///{tmp_path}/directory.db"
    for url in (writer, standby):
        create_engine(url).connect().close()  # empty databases, as RDS creates them
    with pytest.raises(NothingToCopy) as exc:
        seed_recovery(writer, standby, directory, settings)
    assert isinstance(exc.value, NotEmpty)  # the CLI's --if-empty treats it as "nothing to do"
    assert inspect(create_engine(standby)).get_table_names() == []


def test_a_new_recovery_region_is_seeded_from_the_primary(tmp_path, settings):
    """Moving the recovery region (staging: us-west-2 -> us-east-2) starts with an empty recovery
    store and an empty global directory. Seeding copies every confirmed write and re-registers
    tenant names and deletion tombstones, so a failover after the move loses nothing and a deleted
    tenant can't come back."""
    from control_plane.directory import Deletion, Directory, DirectoryEntry
    from control_plane.seed import NotEmpty, seed_recovery

    primary = f"sqlite:///{tmp_path}/primary.db"
    s = dataclasses.replace(settings, database_url=primary)
    app = create_app(s)
    with TestClient(app) as c:
        def run():
            app.state.controller.run_until_idle()

        def signup():
            r = c.post("/v1/signup", json={"email": f"{uuid.uuid4().hex[:6]}@x.example", "name": "D"})
            assert r.status_code == 202, r.text
            run()
            return Dev(c, r.json())

        keep, gone = signup(), signup()
        pid, _ = keep.create_project("app", run=run)
        dropped, _ = keep.create_project("old", run=run)
        assert c.delete(f"/v1/projects/{dropped}", headers=keep.headers(key=uuid.uuid4().hex)).status_code == 202
        assert c.post(f"/v1/tenants/{gone.tenant_id}:offboard",
                      headers=gone.headers(key=uuid.uuid4().hex)).status_code == 202
        run()

    replica, directory = f"sqlite:///{tmp_path}/new-replica.db", f"sqlite:///{tmp_path}/new-directory.db"
    out = seed_recovery(primary, replica, directory, s)
    assert out["confirmed_writes_match"], out["confirmed_write_comparison"]
    assert out["directory"] == {"names": 2, "tombstones": 2}, out["directory"]
    d = Directory(directory)
    with d.sessions() as db:
        assert {e.tenant_id for e in db.scalars(select(DirectoryEntry))} == {keep.tenant_id, gone.tenant_id}
        kinds = {(x.kind, x.id) for x in db.scalars(select(Deletion))}
    d.engine.dispose()
    assert kinds == {("tenant", gone.tenant_id), ("project", dropped)}
    rows = _rows(replica, ["projects"])["projects"]
    assert rows[(pid,)]["name"] == "app"
    with pytest.raises(NotEmpty):  # never on top of data
        seed_recovery(primary, replica, directory, s)


def test_a_fail_back_replaces_the_old_writers_stale_copy_but_never_a_newer_one(tmp_path, settings):
    """A round-trip failover: once us-east-2 writes, us-east-1's store is stale and becomes the new
    standby's copy. `seed-recovery --replace` empties it and copies the new writer over it. It must
    refuse the other way round: a store holding a newer writer lease is the authoritative one, and
    replacing it would throw away confirmed writes."""
    from control_plane.models import WriterLease
    from control_plane.seed import NewerLease, seed_recovery

    writer = f"sqlite:///{tmp_path}/writer.db"
    s = dataclasses.replace(settings, database_url=writer)
    app = create_app(s)
    with TestClient(app) as c:
        r = c.post("/v1/signup", json={"email": "fb@x.example", "name": "D"})
        assert r.status_code == 202, r.text
        app.state.controller.run_until_idle()
        dev = Dev(c, r.json())
        pid, _ = dev.create_project("app", run=app.state.controller.run_until_idle)

    def set_epoch(url, epoch):
        eng = create_engine(url)
        with eng.begin() as conn:
            conn.execute(WriterLease.__table__.delete())
            conn.execute(WriterLease.__table__.insert().values(
                home_region="us-east-1", writer_region="us-east-2", epoch=epoch, updated_at=datetime.now(timezone.utc)))
        eng.dispose()

    stale, directory = f"sqlite:///{tmp_path}/stale.db", f"sqlite:///{tmp_path}/dir.db"
    seed_recovery(writer, stale, directory, s)           # the old copy, from before the failover
    eng = create_engine(stale)
    with eng.begin() as conn:                             # something only the stale copy holds
        conn.exec_driver_sql("UPDATE projects SET name = 'stale'")
    eng.dispose()
    set_epoch(stale, 1)
    set_epoch(writer, 2)                                  # the failover bumped the epoch

    out = seed_recovery(writer, stale, directory, s, replace=True)
    assert out["confirmed_writes_match"], out["confirmed_write_comparison"]
    assert out["replaced_tables"] > 0
    assert _rows(stale, ["projects"])["projects"][(pid,)]["name"] == "app"
    assert _rows(stale, ["writer_leases"])["writer_leases"][("us-east-1",)]["epoch"] == 2

    set_epoch(writer, 3)
    with pytest.raises(NewerLease):                       # never over the authoritative copy
        seed_recovery(stale, writer, directory, s, replace=True)
    assert _rows(writer, ["projects"])["projects"][(pid,)]["name"] == "app"


def test_shipping_survives_a_row_the_copy_holds_under_another_id(pair):
    """Found on AWS staging (CPControllerPassesFailing): the standby control plane runs with the
    primary's region name, and its API counted its own health probes into SLI counters in the
    recovery store. The writer's counter for the same region, class and minute then clashed with it
    on uq_sli_minute, the upsert (keyed on id) failed, and every Tier 2 shipping pass, and with it
    the whole controller pass, failed every five minutes. The standby no longer counts requests, and
    shipping replaces a clashing row in the copy with the writer's (the writer is authoritative)."""
    from control_plane.app import _flush_sli
    from control_plane.models import SliCounter

    # A standby's own requests are not the region's availability.
    for _ in range(3):
        assert pair.cb.get("/healthz").status_code == 200
    _flush_sli(pair.b, pair.b.state.platform)
    assert not _rows(pair.url["replica"], ["sli_counters"])["sli_counters"]

    # Clashing rows already in the copy (written there before this fix) don't stop shipping. The
    # standby's rows took ids from the copy's own sequence, so one can share its id with one of the
    # writer's rows and its minute with another (as on staging).
    now = clock.now().replace(second=0, microsecond=0)
    m1, m2, m3 = (now - timedelta(minutes=k) for k in (3, 2, 1))
    region = pair.a_settings.region
    pa = pair.a.state.platform
    with pa.sessions() as db:
        a = SliCounter(region=region, function_class="critical", minute=m1, total=40, good=39)
        b = SliCounter(region=region, function_class="critical", minute=m2, total=50, good=50)
        db.add_all([a, b])
        db.commit()
        ids = {m1: a.id, m2: b.id}
    eng = create_engine(pair.url["replica"])
    with eng.begin() as c:
        ins = SliCounter.__table__.insert()
        # Rows are written in id order: this one's minute is taken by the first, its id by the second.
        c.execute(ins.values(id=ids[m2], region=region, function_class="critical", minute=m1, total=7, good=7))
        c.execute(ins.values(id=99999, region=region, function_class="critical", minute=m2, total=1, good=1))
        c.execute(ins.values(id=99998, region=region, function_class="critical", minute=m3, total=2, good=2))
    eng.dispose()
    pa.replicator.ship(pa.sessions, (2,))
    copy = _rows(pair.url["replica"], ["sli_counters"])["sli_counters"]
    got = {clock.as_utc(r["minute"]): (r["id"], r["total"], r["good"]) for r in copy.values()
           if r["function_class"] == "critical" and r["region"] == region}
    assert got[m1] == (ids[m1], 40, 39) and got[m2] == (ids[m2], 50, 50)
    assert got[m3] == (99998, 2, 2)  # a row that clashes with nothing the writer sent is left alone


@pytest.mark.skipif(not PG, reason="row locks need Postgres (CP_TEST_REGION_PG)")
def test_two_controller_replicas_never_take_the_same_scheduled_run(pair):
    """Found on AWS staging: both controller replicas found the same schedule due, both submitted its
    run under one idempotency key, and the second one's whole pass failed on uq_idempotency. A
    replica now takes a due schedule with FOR UPDATE SKIP LOCKED: the other skips it."""
    from control_plane.models import Operation, Schedule

    pa = pair.a.state.platform
    with pa.sessions() as db:
        sch = db.scalars(select(Schedule)).first()
        assert sch is not None
        sch.next_run_at = clock.now() - timedelta(seconds=1)
        sid = sch.id
        db.commit()
    ctl = pair.a.state.controller
    # Another replica holds the due schedule while this one runs its pass.
    other = pa.sessions()
    other.scalars(select(Schedule).where(Schedule.id == sid).with_for_update()).first()
    import threading

    try:
        # Skips the locked row instead of submitting it a second time (before the fix, it waited on
        # the lock, then failed on the other replica's idempotency key).
        t = threading.Thread(target=ctl.run_schedules, daemon=True)
        t.start()
        t.join(20)
        assert not t.is_alive(), "the pass waited on a schedule another replica holds"
    finally:
        other.rollback()
        other.close()
    with pa.sessions() as db:
        assert db.get(Schedule, sid).next_run_at <= clock.now()  # still due: this pass didn't take it
    assert ctl.run_schedules() >= 1  # once released, it runs exactly once
    with pa.sessions() as db:
        runs = db.scalars(select(Operation).where(Operation.idempotency_key.like(f"sched:{sid}:%"))).all()
        assert len(runs) == 1


def test_a_planned_switchover_ships_everything_left_before_the_writer_stops(pair, monkeypatch, capsys):
    """`python -m control_plane ship` runs just before a planned switchover stops the old writer:
    it ships every pending Tier 1 and 2 change, so the region taking over starts with all of it.
    A standby has nothing to ship and says so."""
    from control_plane import __main__ as cli
    from control_plane.config import Settings

    pair.signup()
    monkeypatch.setattr(Settings, "from_env", staticmethod(lambda: pair.a_settings))
    from control_plane.models import SliCounter

    with pair.a.state.platform.sessions() as db:          # a change only the writer has so far
        db.add(SliCounter(region="us-east-1", function_class="standard", minute=clock.now().replace(year=2001),
                          total=3, good=3))
        db.commit()
        before = {r.id for r in db.scalars(select(SliCounter))}
    assert not {(i,) for i in before} <= set(_rows(pair.url["replica"], ["sli_counters"])["sli_counters"])
    cli.main(["ship"])
    assert "up to date" in capsys.readouterr().out
    assert before and {(i,) for i in before} <= set(_rows(pair.url["replica"], ["sli_counters"])["sli_counters"])

    monkeypatch.setattr(Settings, "from_env", staticmethod(lambda: pair.b_settings))
    with pytest.raises(SystemExit, match="no recovery store"):
        cli.main(["ship"])
