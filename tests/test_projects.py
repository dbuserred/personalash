"""Projects and services: PRJ-01..04, PRJ-07, API-08, SUB-01, SUB-09, LIM-02, CX-04, CX-08."""
import threading

from fastapi.testclient import TestClient

from control_plane import clock
from control_plane.states import TRANSITIONS, can_transition
from tests.conftest import auth


def test_project_lifecycle_create_list_suspend_resume_delete(client, dev, run):
    """PRJ-01: create, list, suspend, resume and delete; identical state through every client."""
    pid, _ = dev.create_project("app", run=run)
    views = {c: client.get(f"/v1/projects/{pid}", headers=dev.headers(c)).json() for c in ("console", "cli", "api")}
    assert views["console"] == views["cli"] == views["api"]
    assert views["api"]["state"] == "ready" and views["api"]["plan"] == "free"
    assert client.post(f"/v1/projects/{pid}:suspend", headers=dev.headers("cli")).status_code == 202
    run()
    p = client.get(f"/v1/projects/{pid}", headers=dev.h).json()
    # CX-08: suspended, why, and that the next connection resumes it.
    assert p["state"] == "suspended" and p["suspension"]["resumes_on_next_connection"] is True
    assert "next connection resumes" in p["suspension"]["reason"]
    assert client.post(f"/v1/projects/{pid}:resume", headers=dev.headers("console")).status_code == 202
    run()
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "ready"
    assert client.delete(f"/v1/projects/{pid}", headers=dev.h).status_code == 202
    run()
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 404
    assert client.get("/v1/projects", headers=dev.h).json()["items"] == []


def test_every_resource_belongs_to_a_project_with_query_ready_postgres(client, dev, run):
    """PRJ-01, PRJ-02: Postgres first; service > database > branch > endpoint, each with its own readiness."""
    pid, _ = dev.create_project(run=run)
    kinds = {r["kind"]: r for r in dev.resources(pid)}
    assert set(kinds) == {"service", "database", "branch", "endpoint"}
    assert all(r["project_id"] == pid and r["state"] == "ready" for r in kinds.values())
    assert kinds["database"]["parent_id"] == kinds["service"]["id"]
    assert kinds["branch"]["parent_id"] == kinds["database"]["id"]
    assert kinds["endpoint"]["parent_id"] == kinds["branch"]["id"]
    assert kinds["endpoint"]["observed_age_s"] is not None  # CX-04: status carries its age


def test_services_enable_independently_and_concurrent_enables_yield_one(tmp_path, settings, signup):
    """PRJ-02: one at a time after entitlement and dependency checks; two concurrent enables yield one."""
    import dataclasses

    from control_plane import create_app

    # A file database, so each thread gets its own connection, as in production.
    app = create_app(dataclasses.replace(settings, database_url=f"sqlite:///{tmp_path}/cp.db"))
    client = TestClient(app)
    run = app.state.controller.run_until_idle
    r = client.post("/v1/signup", json={"email": "c@x.example", "name": "C"})
    run()
    from tests.conftest import Dev

    dev = Dev(client, r.json())
    pid, _ = dev.create_project(run=run)
    results = []
    barrier = threading.Barrier(4)

    def enable():
        barrier.wait()
        results.append(client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.h))

    threads = [threading.Thread(target=enable) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(r.status_code for r in results).count(202) == 1
    assert all(r.status_code in (202, 409) for r in results)
    run()
    services = [r for r in dev.resources(pid, kind="service")]
    assert sorted(s["service"] for s in services) == ["auth", "mercury"]


def test_failed_enablement_leaves_project_and_other_services_working(client, dev, run, platform):
    """PRJ-02: a failed enablement leaves the database and the other services working."""
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.h)
    run()
    platform.registry.get("storage").fail_next[pid] = "bucket backend unavailable"
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "storage"}, headers=dev.h)
    run()
    op = dev.op(r.json()["operation"]["id"])
    assert op["state"] == "failed" and op["failure"]["class"] == "engine"
    states = {s["service"]: s["state"] for s in dev.resources(pid, kind="service")}
    assert states == {"mercury": "ready", "auth": "ready", "storage": "failed"}
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "ready"
    assert dev.one(pid, "endpoint")["state"] == "ready"
    # A failed create is a named state with an actionable reason (API-08).
    storage = next(s for s in dev.resources(pid, kind="service") if s["service"] == "storage")
    assert "bucket backend unavailable" in storage["state_reason"]


def test_dependencies_and_disable_shows_dependents_first(client, dev, run):
    """PRJ-02: data_api needs mercury; disabling lists dependents and the retention effect first."""
    pid, _ = dev.create_project(run=run)
    assert client.post(f"/v1/projects/{pid}/services", json={"service": "data_api"}, headers=dev.h).status_code == 202
    run()
    r = client.delete(f"/v1/projects/{pid}/services/mercury?confirm=true", headers=dev.h)
    assert r.status_code == 409 and r.json()["error"]["details"]["impact"]["dependent_services"] == ["data_api"]
    r = client.delete(f"/v1/projects/{pid}/services/data_api", headers=dev.h)
    assert r.status_code == 409 and r.json()["confirm_required"] is True
    assert "database data is unaffected" in r.json()["impact"]["data_retention"]
    assert client.delete(f"/v1/projects/{pid}/services/data_api?confirm=true", headers=dev.h).status_code == 202
    run()
    assert [s["service"] for s in dev.resources(pid, kind="service")] == ["mercury"]


def test_branches_and_endpoints_are_independent_resources(client, dev, run):
    """PRJ-03, PRJ-04: a branch with rw and ro endpoints; deleting one endpoint leaves the branch and the other."""
    pid, _ = dev.create_project(run=run)
    db = dev.one(pid, "database")
    main = dev.one(pid, "branch")
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.headers(key="br-1"), json={
        "service": "mercury", "kind": "branch", "name": "feature", "parent_id": db["id"],
        "spec": {"from_branch": main["id"], "ttl_s": 3600}})
    assert r.status_code == 202
    br = r.json()["resource"]
    # A retried branch create yields one branch.
    again = client.post(f"/v1/projects/{pid}/resources", headers=dev.headers(key="br-1"), json={
        "service": "mercury", "kind": "branch", "name": "feature", "parent_id": db["id"],
        "spec": {"from_branch": main["id"], "ttl_s": 3600}})
    assert again.status_code == 200 and again.json()["resource"]["id"] == br["id"]
    run()
    for mode in ("read_write", "read_only"):
        assert client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
            "service": "mercury", "kind": "endpoint", "name": "ep-rw" if mode == "read_write" else "ep-ro", "parent_id": br["id"],
            "spec": {"mode": mode, "max_cu": 1}}).status_code == 202
    run()
    eps = [e for e in dev.resources(pid, kind="endpoint") if e["parent_id"] == br["id"]]
    assert sorted(e["outputs"]["mode"] for e in eps) == ["read_only", "read_write"]
    assert len({e["outputs"]["host"] for e in eps}) == 2
    ro = next(e for e in eps if e["outputs"]["mode"] == "read_only")
    client.delete(f"/v1/projects/{pid}/resources/{ro['id']}", headers=dev.h)
    run()
    left = [e for e in dev.resources(pid, kind="endpoint") if e["parent_id"] == br["id"]]
    assert [e["outputs"]["mode"] for e in left] == ["read_write"] and left[0]["state"] == "ready"
    assert dev.one(pid, "branch", "feature")["state"] == "ready"


def test_expired_branch_releases_compute_and_credentials(client, dev, run):
    """PRJ-04: an expired branch releases its compute and credentials."""
    pid, _ = dev.create_project(run=run)
    db = dev.one(pid, "database")
    br = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "branch", "name": "tmp", "parent_id": db["id"], "spec": {"ttl_s": 600}}).json()
    run()
    ep = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "endpoint", "name": "tmp-rw", "parent_id": br["resource"]["id"],
        "spec": {"max_cu": 1}}).json()["resource"]
    run()
    creds = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=dev.h).json()
    clock.advance(601)
    run()
    assert dev.resources(pid, kind="branch").__len__() == 1  # only main
    gone = client.get(f"/v1/projects/{pid}/resources/{ep['id']}", headers=dev.h).json()
    assert gone["deleted_at"] and gone["capacity"]["current_cu"] == 0  # lineage stays queryable
    r = client.post("/v1/dataplane/connect", json={"endpoint_id": ep["id"], "user": creds["user"],
                                                   "password": creds["password"]})
    assert r.status_code == 401


def test_endpoint_identity_unchanged_across_resize_suspend_resume(client, dev, run, paid_tenant):
    """PRJ-03: endpoint identity does not change on resize, suspension or resume."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    ep = corp.one(pid, "endpoint")
    host = ep["outputs"]["host"]
    r = client.patch(f"/v1/projects/{pid}/resources/{ep['id']}", json={"spec": {"max_cu": 4, "min_cu": 1}},
                     headers=corp.h)
    assert r.status_code == 202 and r.json()["resource"]["state"] == "scaling"
    # API-08: mid-change shows requested and observed at once.
    mid = r.json()["resource"]
    assert mid["requested"]["max_cu"] == 4 and mid["change_in_flight"] is True
    run()
    for action in ("suspend", "resume"):
        client.post(f"/v1/projects/{pid}/resources/{ep['id']}:{action}", headers=corp.h)
        run()
    after = client.get(f"/v1/projects/{pid}/resources/{ep['id']}", headers=corp.h).json()
    assert after["outputs"]["host"] == host and after["state"] == "ready" and not after["change_in_flight"]


def test_capacity_bounds_validated_before_apply(client, paid_tenant, dev, run):
    """SUB-09: min 2 / max 8 kept; min above max rejected; no scaling thresholds; free floor rules."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch")
    base = {"service": "mercury", "kind": "endpoint", "parent_id": br["id"]}
    bad = client.post(f"/v1/projects/{pid}/resources", headers=corp.h,
                      json={**base, "name": "bad", "spec": {"min_cu": 9, "max_cu": 8}})
    assert bad.status_code == 422 and "above max_cu" in bad.json()["error"]["message"]
    thr = client.post(f"/v1/projects/{pid}/resources", headers=corp.h,
                      json={**base, "name": "thr", "spec": {"max_cu": 4, "cpu_threshold": 70}})
    assert thr.status_code == 422
    ok = client.post(f"/v1/projects/{pid}/resources", headers=corp.h,
                     json={**base, "name": "big", "spec": {"min_cu": 2, "max_cu": 8, "suspend_when_idle": False}})
    assert ok.status_code == 202
    run()
    ep = ok.json()["resource"]["id"]
    assert client.get(f"/v1/projects/{pid}/resources/{ep}", headers=corp.h).json()["capacity"]["current_cu"] == 2
    adm = auth("test-admin-token")
    for load, expect in ((20, 8), (0.1, 2), (5, 5)):
        assert client.post("/v1/dataplane/activity", json={"endpoint_id": ep, "load_cu": load},
                           headers=adm).json()["current_cu"] == expect
    # Free plan: no always-ready floor, must suspend when idle.
    dpid, _ = dev.create_project(run=run)
    dbr = dev.one(dpid, "branch")
    r = client.post(f"/v1/projects/{dpid}/resources", headers=dev.h, json={
        **base, "parent_id": dbr["id"], "name": "x", "spec": {"min_cu": 1, "max_cu": 2}})
    assert r.status_code == 422 and "floor" in r.json()["error"]["message"]


def test_published_state_set_and_transitions(client, dev, run):
    """API-08: one published set with allowed transitions; two engines map the same condition the same way."""
    meta = client.get("/v1/meta", headers=dev.h).json()
    assert meta["resource_states"]["states"] == ["creating", "ready", "updating", "scaling", "suspending",
                                                 "suspended", "resuming", "degraded", "unavailable", "deleting",
                                                 "failed"]
    adapters = {a["service"]: a for a in meta["adapters"]}
    m, a = adapters["mercury"]["state_map"], adapters["analytics"]["state_map"]
    # Different internal vocabularies, same published states.
    assert m["stopped"] == a["parked"] == "suspended" and m["available"] == a["active"] == "ready"
    assert m["error"] == a["broken"] == "failed"
    assert not can_transition("suspended", "ready") and not can_transition("creating", "suspended")
    assert all(dst in TRANSITIONS or dst == "deleted" for v in TRANSITIONS.values() for dst in v)
    # API responses never show instance types or hosts (SUB-01).
    pid, _ = dev.create_project(run=run)
    body = client.get(f"/v1/projects/{pid}/resources", headers=dev.h).text
    assert "placement" not in body and '"host": "h' not in body


def test_service_limits_declared_by_adapters_shown_and_enforced(client, dev, run):
    """LIM-02: each declared limit is shown and enforced; exceeding it returns the limit and upgrade path."""
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "analytics"}, headers=dev.h)
    run()
    limits = client.get(f"/v1/tenants/{dev.tenant_id}/limits", headers=dev.h).json()["items"]
    declared = {(row["name"], row.get("declared_by")) for row in limits}
    assert ("concurrent_sessions", "analytics") in declared and ("connections_per_endpoint", "mercury") in declared
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "analytics", "kind": "session", "name": "long", "spec": {"ttl_s": 10 ** 7}})
    assert r.status_code == 422 and "max_session_ttl_s" in r.json()["error"]["message"]
    for i in range(2):
        assert client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
            "service": "analytics", "kind": "session", "name": f"s{i}", "spec": {"ttl_s": 600}}).status_code == 202
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "analytics", "kind": "session", "name": "s2", "spec": {"ttl_s": 600}})
    err = r.json()["error"]
    assert r.status_code == 429 and err["details"]["limit"] == 2 and err["details"]["upgrade_path"] == "payg"
    assert err["scope"] and err["next_step"]  # CX-02


def test_project_move_between_workspaces_keeps_endpoint_and_keys(client, dev, run):
    """PRJ-07: a move changes who can reach the project through workspace grants and nothing else."""
    pid, _ = dev.create_project(run=run)
    before = client.get(f"/v1/projects/{pid}", headers=dev.h).json()
    host = dev.one(pid, "endpoint")["outputs"]["host"]
    ws2 = client.post("/v1/workspaces", json={"name": "team"}, headers=dev.h).json()
    after = client.post(f"/v1/projects/{pid}:transfer", json={"workspace_id": ws2["id"]}, headers=dev.h).json()
    assert after["workspace_id"] == ws2["id"] and after["publishable_key"] == before["publishable_key"]
    assert dev.one(pid, "endpoint")["outputs"]["host"] == host
