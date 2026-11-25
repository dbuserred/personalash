"""Blast radius, safe change, degraded modes and replicas: HA-02, HA-06, HA-07, HA-08."""
import dataclasses
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from control_plane import clock, create_app
from control_plane.controller import Controller
from control_plane.models import Operation, Resource, Tenant, UsageEvent, UsageOutbox
from control_plane.operations import SimulatedCrash
from tests.conftest import ADMIN, Dev, auth


@pytest.fixture
def cells(settings):
    """A region with two cells and one controller per cell."""
    app = create_app(dataclasses.replace(settings, cells=("cell-1", "cell-2")))
    c = TestClient(app)
    p = app.state.platform
    c1 = Controller(p, cells={"cell-1"}, handles_global=True)
    c2 = Controller(p, cells={"cell-2"}, handles_global=False)

    def run():
        for _ in range(100):
            if c1.run_once() + c2.run_once() == 0:
                return

    devs = []
    for _ in range(4):
        r = c.post("/v1/signup", json={"email": f"{uuid.uuid4().hex[:6]}@x.example", "name": "D"})
        devs.append(Dev(c, r.json()))
    run()
    with p.sessions() as db:
        cell_of = {d.tenant_id: db.get(Tenant, d.tenant_id).cell for d in devs}
    return type("Cells", (), {"app": app, "c": c, "p": p, "c1": c1, "c2": c2, "run": staticmethod(run),
                              "devs": devs, "cell_of": cell_of})


def _in(cells, cell):
    return [d for d in cells.devs if cells.cell_of[d.tenant_id] == cell]


def test_tenants_are_spread_across_cells(cells):
    assert sorted(cells.cell_of.values()) == ["cell-1", "cell-1", "cell-2", "cell-2"]


def test_a_failing_cell_controller_affects_only_its_cell(cells):
    """HA-07: a failure affects at most one cell's tenants; other cells are unaffected."""
    def boom(op, name):
        raise SimulatedCrash("cell-1 controller is broken")
    cells.c1.engine.fault_hook = boom
    created = {}
    for d in cells.devs:
        created[d.tenant_id] = cells.c.post("/v1/projects", json={"workspace_id": d.workspace_id, "name": "p"},
                                            headers=d.h).json()["operation"]["id"]
    for _ in range(20):
        try:
            cells.c1.run_once()
        except SimulatedCrash:
            pass
        cells.c2.run_once()
    for d in cells.devs:
        state = d.op(created[d.tenant_id])["state"]
        assert state == ("succeeded" if cells.cell_of[d.tenant_id] == "cell-2" else "running") or \
            (cells.cell_of[d.tenant_id] == "cell-1" and state in ("accepted", "running")), (cells.cell_of[d.tenant_id], state)


def test_bad_config_stops_at_the_canary_cell_and_rolls_back(cells):
    """HA-07, HA-08: a deliberately bad change reaches only the canary cell, fails its health check,
    stops promotion and is rolled back; the next cell never sees it."""
    d1, d2 = _in(cells, "cell-1")[0], _in(cells, "cell-2")[0]
    p1, _ = d1.create_project("a", run=cells.run)
    p2, _ = d2.create_project("b", run=cells.run)
    r = cells.c.post("/v1/platform/rollouts", headers=auth(ADMIN), json={
        "kind": "config", "stages": [["cell-1"], ["cell-2"]], "config": {"max_connections_per_endpoint": 0},
        "bake_s": 60})
    ro = r.json()["id"]
    cells.run()  # canary stage applied; baking
    from control_plane.models import CellConfig

    with cells.p.sessions() as db:
        assert db.get(CellConfig, "cell-1").config["max_connections_per_endpoint"] == 0
        assert db.get(CellConfig, "cell-2") is None
    bad = cells.c.post(f"/v1/projects/{p1}/resources", headers=d1.h, json={
        "service": "mercury", "kind": "endpoint", "name": "x", "parent_id": d1.one(p1, "branch")["id"],
        "spec": {"max_cu": 1}})
    cells.run()
    assert d1.op(bad.json()["operation"]["id"])["state"] == "failed"
    clock.advance(61)
    cells.run()
    view = cells.c.get(f"/v1/platform/rollouts/{ro}", headers=auth(ADMIN)).json()
    assert view["state"] == "rolled_back" and view["current_stage"] == 0
    assert [h["event"] for h in view["history"]] == ["applied", "rolled_back"]
    with cells.p.sessions() as db:
        assert "max_connections_per_endpoint" not in db.get(CellConfig, "cell-1").config
        assert db.get(CellConfig, "cell-2") is None  # never promoted
    cells.c.delete(f"/v1/projects/{p1}/resources/{bad.json()['resource']['id']}", headers=d1.h)  # clean up
    cells.run()
    ok = cells.c.post(f"/v1/projects/{p1}/resources", headers=d1.h, json={
        "service": "mercury", "kind": "endpoint", "name": "y", "parent_id": d1.one(p1, "branch")["id"],
        "spec": {"max_cu": 1}})
    cells.run()
    assert d1.op(ok.json()["operation"]["id"])["state"] == "succeeded"
    assert d2.one(p2, "endpoint")["state"] == "ready"  # the other cell never noticed


def test_good_config_promotes_through_every_stage(cells):
    r = cells.c.post("/v1/platform/rollouts", headers=auth(ADMIN), json={
        "kind": "config", "stages": [["cell-1"], ["cell-2"]], "config": {"max_connections_per_endpoint": 50},
        "bake_s": 30})
    cells.run()
    clock.advance(31)
    cells.run()
    clock.advance(31)
    cells.run()
    view = cells.c.get(f"/v1/platform/rollouts/{r.json()['id']}", headers=auth(ADMIN)).json()
    assert view["state"] == "completed" and [s["state"] for s in view["stages"]] == ["done", "done"]


def test_engine_upgrade_keeps_endpoints_and_a_failing_version_rolls_back(cells):
    """HA-08: upgrade the engine behind running resources: endpoint unchanged, nothing recreated; a
    version that fails validation stops at the canary and is rolled back."""
    d1, d2 = _in(cells, "cell-1")[0], _in(cells, "cell-2")[0]
    p1, _ = d1.create_project("a", run=cells.run)
    p2, _ = d2.create_project("b", run=cells.run)
    for d, p in ((d1, p1), (d2, p2)):
        cells.c.patch(f"/v1/projects/{p}", json={"idle_window_s": 10 ** 6}, headers=d.h)
    before = {d.tenant_id: d.one(p, "endpoint") for d, p in ((d1, p1), (d2, p2))}
    mercury = cells.p.registry.get("mercury")
    mercury.broken_versions.add("16.2-bad")
    r = cells.c.post("/v1/platform/rollouts", headers=auth(ADMIN), json={
        "kind": "engine", "stages": [["cell-1"], ["cell-2"]], "service": "mercury", "to_version": "16.2-bad",
        "bake_s": 30})
    cells.run()
    view = cells.c.get(f"/v1/platform/rollouts/{r.json()['id']}", headers=auth(ADMIN)).json()
    assert view["state"] == "rolled_back" and "validation failed" in view["history"][-1]["reason"]
    with cells.p.sessions() as db:
        assert db.get(Resource, before[d1.tenant_id]["id"]).adapter_version == "16.0-cp1"
        assert db.get(Resource, before[d2.tenant_id]["id"]).adapter_version == "16.0-cp1"
    assert d1.one(p1, "endpoint")["state"] == "ready"
    r = cells.c.post("/v1/platform/rollouts", headers=auth(ADMIN), json={
        "kind": "engine", "stages": [["cell-1"], ["cell-2"]], "service": "mercury", "to_version": "16.1-cp1",
        "bake_s": 30})
    for _ in range(3):
        cells.run()
        clock.advance(31)
    cells.run()
    assert cells.c.get(f"/v1/platform/rollouts/{r.json()['id']}", headers=auth(ADMIN)).json()["state"] == "completed"
    for d, p in ((d1, p1), (d2, p2)):
        after = d.one(p, "endpoint")
        assert after["id"] == before[d.tenant_id]["id"] and after["outputs"]["host"] == before[d.tenant_id]["outputs"]["host"]
        assert after["observed"]["engine_version"] == "16.1-cp1" and after["state"] == "ready"


def test_degraded_modes_match_what_is_published(client, dev, run, admin, platform):
    """HA-06: impair each dependency in turn; behaviour matches the published degraded mode and no usage
    event is lost."""
    modes = client.get("/v1/platform/degraded-modes").json()["modes"]
    assert set(modes) == {"identity", "secrets", "metering", "global_directory", "recovery_store", "engine"}
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=dev.h)
    ep = dev.one(pid, "endpoint")["id"]

    def impair(dep, on, service=None):
        r = client.post("/v1/platform/impairments", json={"dependency": dep, "impaired": on, "service": service},
                        headers=admin)
        assert r.status_code == 200, r.text

    # identity: reads for recent callers, changes fail closed, strangers refused
    impair("identity", True)
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 200
    r = client.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    assert r.status_code == 503 and "fail closed" in r.json()["error"]["message"]
    assert client.get("/v1/projects", headers=auth("cpk_never_seenbefore")).status_code == 503
    impair("identity", False)
    # secrets: credential reveal fails closed; describe still works; rotation waits rather than fails
    impair("secrets", True)
    assert client.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=dev.h).status_code == 503
    assert client.get(f"/v1/projects/{pid}/resources/{ep}", headers=dev.h).status_code == 200
    rot = client.post(f"/v1/projects/{pid}/resources/{ep}:rotate-credentials", headers=dev.h).json()["operation"]["id"]
    run(5)
    assert dev.op(rot)["state"] in ("accepted", "running")
    impair("secrets", False)
    clock.advance(120)
    run()
    assert dev.op(rot)["state"] == "succeeded"
    # metering: usage waits in the outbox, none lost, recorded once on recovery
    impair("metering", True)
    with platform.sessions() as db:
        raw_before = db.scalar(select(func.count()).select_from(UsageEvent))
    clock.advance(600)
    run()
    with platform.sessions() as db:
        held = list(db.scalars(select(UsageOutbox.event_id)))
        assert held and db.scalar(select(func.count()).select_from(UsageEvent)) == raw_before
    impair("metering", False)
    run()
    run()
    with platform.sessions() as db:
        assert db.scalar(select(func.count()).select_from(UsageOutbox)) == 0
        recorded = list(db.scalars(select(UsageEvent.event_id).where(UsageEvent.event_id.in_(held))))
        assert sorted(recorded) == sorted(held)  # every held event recorded, exactly once
    # engine: changes are accepted and wait; describe, list and health keep working
    impair("engine", True, "mercury")
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "branch", "name": "later", "parent_id": dev.one(pid, "database")["id"]})
    assert r.status_code == 202
    run(5)
    assert dev.op(r.json()["operation"]["id"])["state"] in ("accepted", "running")
    assert client.get(f"/v1/projects/{pid}/health", headers=dev.h).status_code == 200
    impair("engine", False, "mercury")
    clock.advance(120)
    run()
    assert dev.op(r.json()["operation"]["id"])["state"] == "succeeded"


def test_controller_replicas_share_work_without_duplicates_or_loss(client, signup, platform):
    """HA-02: the loss of a controller process loses no accepted operation, and replicas never
    duplicate an effect."""
    a, b = Controller(platform), Controller(platform)
    devs = [signup() for _ in range(3)]
    ops = [client.post("/v1/projects", json={"workspace_id": d.workspace_id, "name": "p"}, headers=d.h).json()
           ["operation"]["id"] for d in devs]

    def crash_once(op, name):
        if name == "create_database":
            a.engine.fault_hook = None
            raise SimulatedCrash("replica a died")
    a.engine.fault_hook = crash_once
    with pytest.raises(SimulatedCrash):
        for _ in range(50):
            a.run_once()
            b.run_once()
    clock.advance(31)  # a's lease expires
    for _ in range(50):
        if a.run_once() + b.run_once() == 0:
            break
    with platform.sessions() as db:
        states = [db.get(Operation, o).state for o in ops]
        endpoints = db.scalar(select(func.count()).select_from(Resource).where(Resource.kind == "endpoint"))
    assert states == ["succeeded"] * 3 and endpoints == 3


def test_an_offboarded_tenant_frees_its_place_in_a_full_cell(settings):
    """A cell holds max_tenants_per_cell tenants that still exist. Offboarded (deleted) tenants
    don't count, or a region whose canary signs up and offboards a tenant every few minutes
    would eventually refuse every sign-up."""
    app = create_app(dataclasses.replace(settings, cells=("cell-1",), max_tenants_per_cell=2))
    with TestClient(app) as c:
        ctl = app.state.controller

        def signup():
            return c.post("/v1/signup", json={"email": f"{uuid.uuid4().hex[:6]}@x.example", "name": "D"})

        devs = [Dev(c, signup().json()) for _ in range(2)]
        ctl.run_until_idle(100)
        full = signup()
        assert full.status_code == 503 and "every cell" in full.json()["error"]["message"]
        r = c.post(f"/v1/tenants/{devs[0].tenant_id}:offboard", headers=devs[0].h)
        assert r.status_code == 202, r.text
        ctl.run_until_idle(200)
        with app.state.platform.sessions() as db:
            assert db.get(Tenant, devs[0].tenant_id).state == "deleted"
        assert signup().status_code == 202
