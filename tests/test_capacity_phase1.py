"""Capacity, placement and isolation in Phase 1: SUB-02, SUB-04, SUB-06, SUB-08, LIM-03, HA-11 (zones)."""
import pytest
from sqlalchemy import select

from control_plane import errors
from control_plane.models import Resource
from tests.conftest import ADMIN, auth


def _ep(client, d, pid, name, branch_id, **spec):
    r = client.post(f"/v1/projects/{pid}/resources", headers=d.h, json={
        "service": "mercury", "kind": "endpoint", "name": name, "parent_id": branch_id, "spec": spec})
    assert r.status_code == 202, r.text
    return r.json()["resource"]["id"]


def test_under_pressure_lower_priority_gives_way_in_published_order(client, signup, paid_tenant, run, platform):
    """SUB-04 + release gate 'capacity pressure': drive shared capacity to saturation; production work
    still lands; lower classes give way in the published order; no tenant loses data."""
    platform.capacity.total, platform.capacity.reserve, platform.capacity.hosts = 6.0, 1.0, 1
    free = signup()
    fp, _ = free.create_project("free", run=run)  # standard: 1 CU
    client.patch(f"/v1/projects/{fp}", json={"idle_window_s": 10 ** 6}, headers=free.h)
    db_ = free.one(fp, "database")
    dev_branch = client.post(f"/v1/projects/{fp}/resources", headers=free.h, json={
        "service": "mercury", "kind": "branch", "name": "feature", "parent_id": db_["id"]}).json()["resource"]["id"]
    run()
    dev_ep = _ep(client, free, fp, "feature-rw", dev_branch, max_cu=1)  # development: 1 CU
    client.post(f"/v1/projects/{fp}/services", json={"service": "analytics"}, headers=free.h)
    run()
    sess = client.post(f"/v1/projects/{fp}/resources", headers=free.h, json={
        "service": "analytics", "kind": "session", "name": "etl", "spec": {"ttl_s": 3600}}).json()["resource"]["id"]
    run()  # background: 1 CU. Pool: 6 total - 1 reserve = 5 usable, 3 used.
    meta = client.get("/v1/meta", headers=free.h).json()["priority_classes"]
    assert [c["class"] for c in meta] == ["background", "development", "standard", "production"]
    corp = paid_tenant()
    cp, _ = corp.create_project("prod", run=run)  # production: 1 CU -> 4 used
    client.patch(f"/v1/projects/{cp}", json={"idle_window_s": 10 ** 6}, headers=corp.h)
    big = _ep(client, corp, cp, "prod-big", corp.one(cp, "branch")["id"], min_cu=2, max_cu=2,
              suspend_when_idle=False)  # needs 2: 1 free, so one lower-class workload must give way
    run()
    assert client.get(f"/v1/projects/{cp}/resources/{big}", headers=corp.h).json()["state"] == "ready"
    states = {rid: client.get(f"/v1/projects/{fp}/resources/{rid}", headers=free.h).json()
              for rid in (sess, dev_ep, free.one(fp, "endpoint", "main-rw")["id"])}
    assert states[sess]["state"] == "suspended" and "background work gives way" in states[sess]["state_reason"]
    assert states[dev_ep]["state"] == "ready"  # development outranks background: untouched
    assert states[free.one(fp, "endpoint", "main-rw")["id"]]["state"] == "ready"
    # Production never preempts production, and nothing is preempted for equal or lower classes.
    with platform.sessions() as db:
        prod = db.get(Resource, big)
        assert platform.capacity.preemptable(db, prod, 100) == []


def test_move_between_compute_designs_changes_nothing_for_the_customer(client, paid_tenant, run, platform, admin):
    """SUB-08: move a workload class between compute designs: API, project, endpoint and bill unchanged."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    ep = corp.one(pid, "endpoint")
    before = client.get(f"/v1/projects/{pid}/resources/{ep['id']}", headers=corp.h).json()
    r = client.post("/v1/platform/compute-designs:move", headers=admin,
                    json={"service": "mercury", "kind": "endpoint", "design": "dedicated-instances"})
    assert r.status_code == 200 and ep["id"] in r.json()["moved"]
    with platform.sessions() as db:
        placed = db.get(Resource, ep["id"]).placement
    assert placed["compute_design"] == "dedicated-instances" and placed["host"].startswith("di")
    after = client.get(f"/v1/projects/{pid}/resources/{ep['id']}", headers=corp.h).json()
    same = lambda v: {k: x for k, x in v.items() if k not in ("updated_at", "observed_age_s")}  # noqa: E731
    assert same(before) == same(after)
    units = {line["unit"] for line in client.get(f"/v1/projects/{pid}/usage", headers=corp.h).json()["lines"]}
    assert units <= {"compute.cu_s", "backup.byte_hour"}  # same meter, same price


def test_workload_classes_protect_serving(client, paid_tenant, run, platform):
    """LIM-03: run an index build, ingestion and queries against one resource at once; serving meets its
    objective, background gives way, and a refusal names the class, the limit and whether retrying helps."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    ep = _ep(client, corp, pid, "big", corp.one(pid, "branch")["id"], min_cu=4, max_cu=4, suspend_when_idle=False)
    run()
    gw = platform.gateway
    assert gw.endpoints[ep].capacity_cu == 4
    build = [gw.admit_work(ep, "build", 0.4) for _ in range(2)]  # build share 0.2 * 4 = 0.8 CU
    with pytest.raises(errors.QuotaExceeded) as e:
        gw.admit_work(ep, "build", 0.4)
    d = e.value.details
    assert d["workload_class"] == "build" and d["limit_cu"] == 0.8 and d["retry_helps"] is True
    maint = gw.admit_work(ep, "maintenance", 0.4)
    # Serving still gets everything the background classes don't hold.
    serving = gw.admit_work(ep, "serving", 4 - 0.8 - 0.4)
    assert serving["admitted_cu"] == pytest.approx(2.8)
    gw.finish_work(build[0]["work_id"])
    assert gw.admit_work(ep, "build", 0.4)
    del maint
    with pytest.raises(errors.InvalidRequest):
        gw.admit_work(ep, "ingestion", 0.1)  # Mercury doesn't declare it
    # The route takes the data-plane credential (the operator token stands in without CP_DATAPLANE_TOKEN).
    r = client.post("/v1/dataplane/work", json={"endpoint_id": ep, "workload_class": "build", "cu": 5},
                    headers=auth(ADMIN))
    assert r.status_code == 429 and r.json()["error"]["details"]["workload_class"] == "build"


def test_isolation_choices_and_placement_match_policy(client, paid_tenant, signup, run, platform):
    """SUB-02, SUB-06: a policy forbidding shared infrastructure blocks it for every project; dedicated
    workloads share hosts with no other tenant; under mixed load, placement matches each choice;
    forbidding logical sharing blocks services that only offer it."""
    a, b = paid_tenant(), paid_tenant()
    client.patch(f"/v1/tenants/{a.tenant_id}", json={"isolation": ["dedicated"]}, headers=a.h)
    r = client.post("/v1/projects", json={"workspace_id": a.workspace_id, "name": "s", "isolation": "shared"}, headers=a.h)
    assert r.status_code == 422 and "isolation" in r.json()["error"]["message"]
    pa, _ = a.create_project("d1", run=run, isolation="dedicated")
    pa2, _ = a.create_project("d2", run=run, isolation="dedicated")
    pb, _ = b.create_project("s1", run=run)
    small = signup()
    small.create_project("free", run=run)
    with platform.sessions() as db:
        rows = db.scalars(select(Resource).where(Resource.current_cu > 0)).all()
        for r in rows:
            assert r.placement["isolation"] == r.isolation
        a_hosts = {r.placement["host"] for r in rows if r.tenant_id == a.tenant_id}
        others = {r.placement["host"] for r in rows if r.tenant_id != a.tenant_id}
    assert a_hosts and not (a_hosts & others)  # nobody else on a's dedicated hosts
    ev = client.get(f"/v1/tenants/{a.tenant_id}/placement", headers=a.h).json()["items"]
    assert ev and all(e["isolation"] == "dedicated" and e["matches_policy"] for e in ev)
    client.patch(f"/v1/tenants/{b.tenant_id}", json={"forbid_logical_sharing": True}, headers=b.h)
    r = client.post(f"/v1/projects/{pb}/services", json={"service": "auth"}, headers=b.h)
    assert r.status_code == 403 and "logically shared" in r.json()["error"]["message"]
    assert client.post(f"/v1/projects/{pb}/services", json={"service": "analytics"}, headers=b.h).status_code == 202


def test_zone_loss_recovers_workloads_in_other_zones(client, signup, run, platform, admin):
    """HA-02/HA-11: lose an availability zone; its workloads restart in other zones with the same endpoint."""
    devs = [signup() for _ in range(4)]
    projects = []
    for d in devs:
        pid, _ = d.create_project(run=run)
        client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=d.h)
        projects.append((d, pid))
    with platform.sessions() as db:
        zones = {r.id: r.placement["zone"] for r in db.scalars(select(Resource).where(Resource.current_cu > 0))}
    lost = sorted(set(zones.values()))[0]
    hit = {rid for rid, z in zones.items() if z == lost}
    hosts_before = {d.one(p, "endpoint")["id"]: d.one(p, "endpoint")["outputs"]["host"] for d, p in projects}
    client.post("/v1/platform/failures", json={"type": "zone_lost", "region": "us-east-1", "zone": lost}, headers=admin)
    run()
    with platform.sessions() as db:
        for r in db.scalars(select(Resource).where(Resource.current_cu > 0)):
            assert r.placement["zone"] != lost and r.state == "ready"
    for d, p in projects:
        ep = d.one(p, "endpoint")
        assert ep["outputs"]["host"] == hosts_before[ep["id"]]
    assert hit  # something was actually in the lost zone
