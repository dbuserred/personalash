"""Failure and compensation paths, and same-key races: API-02, API-03, API-06, PRJ-01, SUB-03, SUB-07."""
import dataclasses
import threading
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from control_plane import clock, create_app
from control_plane.metering import allowance_row, period_of
from control_plane.models import Operation, Project, Resource
from tests.conftest import Dev


def test_project_create_failing_midway_releases_compute_and_says_why(client, dev, run, platform):
    """PRJ-01, SUB-07: when compute can't be placed after Postgres is created, the project ends in a
    named failed state with the reason, every half-made resource is marked failed, and nothing keeps
    holding capacity."""
    platform.capacity.total, platform.capacity.reserve = 1.5, 1.0  # 0.5 CU usable: too small for 1 CU
    r = client.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "squeezed"}, headers=dev.h)
    assert r.status_code == 202
    pid = r.json()["project"]["id"]
    for _ in range(platform.settings.max_attempts + 1):
        run()
        clock.advance(120)
    op = dev.op(r.json()["operation"]["id"])
    assert op["state"] == "failed" and op["failure"]["class"] == "capacity" and op["failure"]["next_step"]
    proj = client.get(f"/v1/projects/{pid}", headers=dev.h).json()
    assert proj["state"] == "failed" and "capacity" in proj["state_reason"]
    stuck = [r for r in dev.resources(pid) if r["state"] in ("creating", "resuming")]
    assert not stuck  # nothing left half-made
    with platform.sessions() as db:
        assert platform.capacity.allocated(db, "us-east-1") == 0
    alerts = client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()["items"]
    assert any(a["kind"] == "deployment_failed" and a["project_id"] == pid for a in alerts)


def test_resume_refused_inside_the_workflow_reverts_to_suspended(client, dev, run, platform):
    """SUB-03, FIN-02: if allowance runs out between the admission check and the resume itself, the
    resume is refused, the endpoint goes back to suspended with the reason, and nothing is allocated."""
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    run()
    r = client.post(f"/v1/projects/{pid}:resume", headers=dev.h)
    assert r.status_code == 202  # admitted at the API
    with platform.sessions() as db:  # ...then the allowance is used up before the workflow runs
        al = allowance_row(db, dev.tenant_id, "us-east-1", period_of(clock.now()))
        al.consumed_cu_s = al.granted_cu_s
        db.commit()
    run()
    op = dev.op(r.json()["operation"]["id"])
    assert op["state"] == "failed" and op["failure"]["class"] == "admission"
    ep = dev.one(pid, "endpoint")
    assert ep["state"] == "suspended" and "resume refused" in ep["state_reason"]
    assert ep["capacity"]["current_cu"] == 0
    proj = client.get(f"/v1/projects/{pid}", headers=dev.h).json()
    assert proj["state"] == "suspended" and "resume refused" in proj["state_reason"]


def test_engine_declared_expiry_tears_the_resource_down(client, dev, run, platform, monkeypatch):
    """API-06: an engine's event-triggered workflow can declare a resource expired; the control plane
    then tears it down and its children through the normal delete path."""
    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")
    monkeypatch.setattr(platform.registry.get("mercury"), "run_workflow",
                        lambda name, res, params: {"expire": True} if name == "refresh_connection_pooler" else {})
    client.post(f"/v1/projects/{pid}/resources/{ep['id']}:rotate-credentials", headers=dev.h)
    run()
    gone = client.get(f"/v1/projects/{pid}/resources/{ep['id']}", headers=dev.h).json()
    assert gone["deleted_at"] is not None and gone["capacity"]["current_cu"] == 0
    assert dev.one(pid, "branch")["state"] == "ready"  # only the expired resource went


def test_duplicate_names_are_refused_with_a_next_step(client, dev, run, paid_tenant):
    """CX-02: a name already used in the same place is refused, naming what to do."""
    pid, _ = dev.create_project(run=run)
    db_ = dev.one(pid, "database")
    body = {"service": "mercury", "kind": "branch", "name": "twin", "parent_id": db_["id"]}
    assert client.post(f"/v1/projects/{pid}/resources", json=body, headers=dev.h).status_code == 202
    r = client.post(f"/v1/projects/{pid}/resources", json=body, headers=dev.h)
    assert r.status_code == 409 and "already exists" in r.json()["error"]["message"] and r.json()["error"]["next_step"]
    wbody = {"kind": "dataset", "name": "twin", "content": "a"}
    assert client.post(f"/v1/workspaces/{dev.workspace_id}/resources", json=wbody, headers=dev.h).status_code == 202
    r = client.post(f"/v1/workspaces/{dev.workspace_id}/resources", json=wbody, headers=dev.h)
    assert r.status_code == 409 and "exists" in r.json()["error"]["message"]
    corp = paid_tenant()  # room under the plan's project limit, so the name is what's refused
    r = client.post("/v1/projects", json={"workspace_id": corp.workspace_id, "name": "twin"}, headers=corp.h)
    r2 = client.post("/v1/projects", json={"workspace_id": corp.workspace_id, "name": "twin"}, headers=corp.h)
    assert r.status_code == 202 and r2.status_code == 409 and r2.json()["error"]["next_step"]


def _file_app(tmp_path, settings):
    app = create_app(dataclasses.replace(settings, database_url=f"sqlite:///{tmp_path}/race.db"))
    c = TestClient(app)
    r = c.post("/v1/signup", json={"email": f"{uuid.uuid4().hex[:6]}@x.example", "name": "R"})
    app.state.controller.run_until_idle()
    return app, c, Dev(c, r.json())


def _race(n, fn):
    barrier = threading.Barrier(n)
    out = []

    def go():
        barrier.wait()
        out.append(fn())
    threads = [threading.Thread(target=go) for _ in range(n)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    return out


def test_concurrent_requests_with_the_same_key_yield_one_operation(tmp_path, settings):
    """API-02: the same request sent at the same moment from several clients with one key returns one
    operation to all of them; none gets an error and no second operation exists."""
    app, c, dev = _file_app(tmp_path, settings)
    pid, _ = dev.create_project(run=app.state.controller.run_until_idle)
    results = _race(4, lambda: c.post(f"/v1/projects/{pid}:suspend",
                                      headers={**dev.h, "Idempotency-Key": "same-moment"}))
    assert all(r.status_code in (200, 202) for r in results), [r.text for r in results]
    assert len({r.json()["operation"]["id"] for r in results}) == 1
    assert sorted(r.json()["replayed"] for r in results).count(False) == 1
    with app.state.platform.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Operation).where(Operation.type == "project.suspend")) == 1


def test_concurrent_creates_with_the_same_key_yield_one_project(tmp_path, settings):
    """API-02: concurrent creates with one key return the original operation, not a name conflict."""
    app, c, dev = _file_app(tmp_path, settings)
    body = {"workspace_id": dev.workspace_id, "name": "once"}
    results = _race(4, lambda: c.post("/v1/projects", json=body, headers={**dev.h, "Idempotency-Key": "create-once"}))
    assert all(r.status_code in (200, 202) for r in results), [r.text for r in results]
    assert len({r.json()["operation"]["id"] for r in results}) == 1
    with app.state.platform.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Project).where(Project.tenant_id == dev.tenant_id)) == 1
        assert db.scalar(select(func.count()).select_from(Resource).where(Resource.tenant_id == dev.tenant_id)) == 0
