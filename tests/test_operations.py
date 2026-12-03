"""Operations: API-02, API-03, API-04, API-06, LIM-01, CX-01, CX-02, CX-03, CX-06."""
import uuid

import pytest
from sqlalchemy import func, select

from control_plane import clock
from control_plane.adapters.base import (ActionRequest, AdapterRegistry, IncompatibleAdapter, Snapshot)
from control_plane.controller import Controller
from control_plane.models import LedgerEntry, Operation, Project, Resource
from control_plane.operations import SimulatedCrash


def _crash_once_after(engine, step_name):
    fired = {"n": 0}

    def hook(op, name):
        if name == step_name and fired["n"] == 0:
            fired["n"] += 1
            raise SimulatedCrash(name)
    engine.fault_hook = hook
    return fired


def test_interrupted_provisioning_retry_finds_one_of_everything(client, dev, run, app, platform):
    """API-02 + release-gate 'retry correctness': interrupt after compute is allocated and before the
    reply; a retry from another client finds one resource, one operation, one billing effect."""
    key = "create-shop-1"
    body = {"workspace_id": dev.workspace_id, "name": "shop"}
    r1 = client.post("/v1/projects", json=body, headers=dev.headers("console", key))
    controller = app.state.controller
    fired = _crash_once_after(controller.engine, "create_endpoint")  # compute allocated, effect done
    with pytest.raises(SimulatedCrash):
        controller.run_until_idle()
    assert fired["n"] == 1
    # "Controller restart": a fresh controller after the lease expires.
    clock.advance(60)
    Controller(platform).run_until_idle()
    r2 = client.post("/v1/projects", json=body, headers=dev.headers("cli", key))
    assert r2.status_code == 200 and r2.json()["replayed"] is True
    assert "no new work started" in r2.json()["message"]  # CX-03
    assert r2.json()["operation"]["id"] == r1.json()["operation"]["id"]
    assert r2.headers["Idempotent-Replayed"] == "true"
    clock.advance(30)
    Controller(platform).run_until_idle()
    with platform.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Project).where(Project.tenant_id == dev.tenant_id)) == 1
        assert db.scalar(select(func.count()).select_from(Resource).where(
            Resource.tenant_id == dev.tenant_id, Resource.kind == "endpoint")) == 1
        assert db.scalar(select(func.count()).select_from(Operation).where(
            Operation.tenant_id == dev.tenant_id, Operation.type == "project.create")) == 1
        # One billing effect per metered interval: event IDs are unique in the ledger.
        ids = db.scalars(select(LedgerEntry.event_id).where(LedgerEntry.tenant_id == dev.tenant_id)).all()
        assert len(ids) == len(set(ids))
    assert dev.op(r1.json()["operation"]["id"])["state"] == "succeeded"


def test_idempotency_window_and_payload_rules(client, dev, run):
    """API-02: same key + same payload within 24 h returns the original; different payload rejected;
    after the window the key starts a new operation; rejected-before-accept requests don't consume it."""
    pid, _ = dev.create_project(run=run)
    db_ = dev.one(pid, "database")
    body = {"service": "mercury", "kind": "branch", "name": "b1", "parent_id": db_["id"]}
    # Rejected by validation first: the key is not consumed.
    bad = client.post(f"/v1/projects/{pid}/resources", headers=dev.headers(key="k1"),
                      json={**body, "name": "Not Valid!"})
    assert bad.status_code == 422
    r1 = client.post(f"/v1/projects/{pid}/resources", headers=dev.headers(key="k1"), json=body)
    assert r1.status_code == 202
    clock.advance(23 * 3600)
    r2 = client.post(f"/v1/projects/{pid}/resources", headers=dev.headers(key="k1"), json=body)
    assert r2.status_code == 200 and r2.json()["operation"]["id"] == r1.json()["operation"]["id"]
    r3 = client.post(f"/v1/projects/{pid}/resources", headers=dev.headers(key="k1"), json={**body, "name": "b2"})
    assert r3.status_code == 422 and r3.json()["error"]["code"] == "idempotency_key_reused"
    run()
    clock.advance(2 * 3600)
    r4 = client.post(f"/v1/projects/{pid}/resources", headers=dev.headers(key="k1"), json={**body, "name": "b3"})
    assert r4.status_code == 202 and r4.json()["operation"]["id"] != r1.json()["operation"]["id"]


def test_key_scoped_to_tenant_and_project_not_client(client, signup, run):
    """API-02: the key is scoped to the tenant and project, so another tenant's identical key is independent."""
    a, b = signup(), signup()
    pa, _ = a.create_project(run=run)
    pb, _ = b.create_project(run=run)
    for d, pid in ((a, pa), (b, pb)):
        r = client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=d.headers(key="same"))
        assert r.status_code == 202 and r.json()["replayed"] is False


def test_rate_limited_request_succeeds_when_retried_with_its_key(client, dev, run, app):
    """LIM-01, API-02: a throttled caller gets the limit, scope and retry guidance; the key isn't consumed."""
    pid, _ = dev.create_project(run=run)
    rl = app.state.ratelimiter
    rl.s = rl.s.__class__(**{**rl.s.__dict__, "change_burst": 2, "change_refill": 1.0})
    codes = [client.post(f"/v1/projects/{pid}:suspend", headers=dev.headers(key=f"s{i}")).status_code for i in range(3)]
    assert codes[-1] == 429
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.headers(key="enable-auth"))
    err = r.json()["error"]
    assert r.status_code == 429 and err["code"] == "throttled" and err["details"]["limit"]["burst"] == 2
    assert err["scope"].startswith(f"tenant:{dev.tenant_id}/region:") and "Retry after" in err["next_step"]
    assert int(r.headers["Retry-After"]) >= 1
    clock.advance(2)
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.headers(key="enable-auth"))
    assert r.status_code == 202 and r.json()["replayed"] is False


def test_noisy_tenant_does_not_starve_another(client, signup, paid_tenant, run, app):
    """LIM-01: bulk work from one tenant does not delay another; buckets are per tenant."""
    noisy, quiet = signup(), paid_tenant()
    rl = app.state.ratelimiter
    rl.s = rl.s.__class__(**{**rl.s.__dict__, "change_burst": 5, "change_refill": 0.001})
    noisy_codes = [client.post("/v1/workspaces", json={"name": f"w{i}"}, headers=noisy.h).status_code for i in range(8)]
    assert 429 in noisy_codes
    assert client.post("/v1/workspaces", json={"name": "fine"}, headers=quiet.h).status_code == 201
    # Fair scheduling: the quiet tenant's operation is picked in the same pass as the noisy queue.
    pq, _ = quiet.create_project("q")
    engine = app.state.controller.engine
    picked = engine.runnable()
    with app.state.platform.sessions() as db:
        tenants = {db.get(Operation, i).tenant_id for i in picked}
    assert quiet.tenant_id in tenants


def test_operation_fields_identical_across_clients_and_restart(client, dev, run, platform):
    """API-03, CX-01, CX-06: started in the console, read through the API, retried from the CLI:
    one operation with identical fields, before and after a controller restart."""
    key = uuid.uuid4().hex
    body = {"workspace_id": dev.workspace_id, "name": "multi"}
    started = client.post("/v1/projects", json=body, headers=dev.headers("console", key)).json()["operation"]
    via_api = client.get(f"/v1/operations/{started['id']}", headers=dev.headers("api")).json()
    via_cli = client.post("/v1/projects", json=body, headers=dev.headers("cli", key)).json()["operation"]
    assert started == via_api == via_cli
    assert via_api["client"] == "console" and via_api["requester_id"] == dev.user_id
    Controller(platform).run_until_idle()  # a different controller instance
    after = {c: client.get(f"/v1/operations/{started['id']}", headers=dev.headers(c)).json()
             for c in ("console", "cli", "api")}
    assert after["console"] == after["cli"] == after["api"]
    assert after["api"]["state"] == "succeeded" and after["api"]["progress"] == 100
    assert [s["state"] for s in after["api"]["steps"]] == ["done"] * len(after["api"]["steps"])


def test_failed_operation_has_classified_reason_and_next_step(client, dev, run, platform):
    """API-03, CX-02: failure class, reason and next step on the operation; resource in a named state."""
    pid, _ = dev.create_project(run=run)
    platform.registry.get("auth").fail_next[pid] = "signing key service unreachable"
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.h)
    run()
    op = dev.op(r.json()["operation"]["id"])
    assert op["failure"] == {"class": "engine", "reason": "signing key service unreachable",
                             "next_step": op["failure"]["next_step"]} and op["failure"]["next_step"]


def test_cancel_before_start_and_uncancellable_step(client, dev, run):
    """API-03: operations can be cancelled where the step allows."""
    r = client.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "c1"}, headers=dev.h)
    op_id = r.json()["operation"]["id"]
    c = client.post(f"/v1/operations/{op_id}:cancel", headers=dev.h)
    assert c.status_code == 200 and c.json()["state"] == "cancelled"
    run()
    assert client.get("/v1/projects", headers=dev.h).json()["items"] == []
    pid, done_op = dev.create_project("c2", run=run)
    assert client.post(f"/v1/operations/{done_op}:cancel", headers=dev.h).status_code == 409


def test_adapter_contract_conformance_two_engines(platform):
    """API-04: Mercury and a second engine (DuckDB analytics) pass the same suite for shared actions;
    repeating an apply with the same operation ID changes nothing; unsupported actions are explicit."""
    cases = {"mercury": ("endpoint", {"mode": "read_write", "max_cu": 1}), "analytics": ("session", {"ttl_s": 60})}
    for service, (kind, spec) in cases.items():
        adapter = platform.registry.get(service)
        m = adapter.manifest
        assert m.contract_version.startswith("1.") and m.kinds[kind].compute
        assert {"create", "delete", "suspend", "resume"} <= m.kinds[kind].actions
        assert m.meters and m.limits["free"] and m.recovery.get("rto_s") is not None
        tid, pid = "tnt_" + "a" * 20, "prj_" + "b" * 20
        if service == "mercury":
            adapter.apply(_req("op_1", "create", _snap("res_" + "1" * 20, tid, pid, None, service, "database", {})))
            branch = _snap("res_" + "2" * 20, tid, pid, "res_" + "1" * 20, service, "branch", {})
            adapter.apply(_req("op_1", "create", branch))
            parent = branch
        else:
            parent = None
        res = _snap("res_" + "3" * 20, tid, pid, parent.id if parent else None, service, kind, spec)
        r1 = adapter.apply(_req("op_x", "create", res, parent))
        r2 = adapter.apply(_req("op_x", "create", res, parent))
        assert r1.outputs == r2.outputs and m.published_state(r1.internal_state) == "ready"
        assert m.published_state(adapter.observe(res).internal_state) == "ready"
        s1 = adapter.apply(_req("op_s", "suspend", res, parent))
        assert m.published_state(s1.internal_state) == "suspended"
        assert m.published_state(adapter.observe(res).internal_state) == "suspended"
        adapter.apply(_req("op_r", "resume", res, parent))
        assert adapter.observe(res).ready
        unsupported = adapter.apply(_req("op_u", "teleport", res, parent))
        assert unsupported.unsupported and service in unsupported.unsupported
        assert adapter.health()["status"] == "healthy"
        assert adapter.plan(_req("op_p", "create", res, parent)).estimate
        adapter.apply(_req("op_d", "delete", res, parent))
        assert not adapter.observe(res).ready


def test_version_mismatch_fails_before_any_work():
    """API-04: an adapter built for another contract major version cannot register."""
    import dataclasses

    from control_plane.adapters.services import auth_adapter

    a = auth_adapter()
    a.manifest = dataclasses.replace(a.manifest, contract_version="2.0")
    with pytest.raises(IncompatibleAdapter):
        AdapterRegistry().register(a)


def test_workflows_start_by_event_schedule_and_failure(client, dev, run, admin, platform):
    """API-06: start a workflow by each of the three means."""
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 3600}, headers=dev.h)  # stay active
    ep = dev.one(pid, "endpoint")
    # event
    client.post(f"/v1/projects/{pid}/resources/{ep['id']}:rotate-credentials", headers=dev.h)
    run()
    # schedule (analytics declares warm_pool_maintenance every 300 s)
    clock.advance(301)
    run()
    # failure: lose the host running the endpoint
    with platform.sessions() as db:
        host = db.get(Resource, ep["id"]).placement["host"]
    client.post("/v1/platform/failures", json={"region": "us-east-1", "host": host}, headers=admin)
    run()
    with platform.sessions() as db:
        triggers = {o.trigger for o in db.scalars(select(Operation).where(Operation.state == "succeeded"))}
        recovered = db.get(Resource, ep["id"])
        assert recovered.placement["host"] != host and recovered.state == "ready"
    assert {"event", "schedule", "failure"} <= triggers
    after = dev.one(pid, "endpoint")
    assert after["outputs"]["host"] == ep["outputs"]["host"]  # HA-11: same endpoint


def test_interrupted_workflow_resumes_once(client, dev, run, app, platform):
    """API-06: interrupt the controller mid-workflow; it resumes once and produces one effect."""
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "analytics"}, headers=dev.h)
    run()
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h,
                    json={"service": "analytics", "kind": "session", "name": "s", "spec": {"ttl_s": 600}})
    _crash_once_after(app.state.controller.engine, "create")
    with pytest.raises(SimulatedCrash):
        app.state.controller.run_until_idle()
    clock.advance(31)
    Controller(platform).run_until_idle()
    op = dev.op(r.json()["operation"]["id"])
    assert op["state"] == "succeeded"
    rid = r.json()["resource"]["id"]
    creates = [c for c in platform.registry.get("analytics").calls if c[1] == rid and c[2] == "create"]
    assert len(creates) == 2 and len({c[0] for c in creates}) == 1  # step re-ran under the same operation ID
    assert len([x for x in dev.resources(pid, kind="session")]) == 1


def test_failing_workflow_reports_reason_instead_of_retrying_forever(client, dev, run, platform):
    """API-06: a workflow that keeps failing stops after bounded retries with a classified reason
    against its resource."""
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "analytics"}, headers=dev.h)
    run()
    adapter = platform.registry.get("analytics")
    calls = []

    def broken(req):
        calls.append(req.action)
        raise RuntimeError("warm pool exhausted")
    adapter._session, original = broken, adapter._session
    try:
        r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h,
                        json={"service": "analytics", "kind": "session", "name": "s", "spec": {"ttl_s": 600}})
        for _ in range(5):
            run()
            clock.advance(10)
    finally:
        adapter._session = original
    op = dev.op(r.json()["operation"]["id"])
    assert op["state"] == "failed" and op["failure"]["class"] == "internal"
    assert len(calls) == platform.settings.max_attempts
    res = client.get(f"/v1/projects/{pid}/resources/{r.json()['resource']['id']}", headers=dev.h).json()
    assert res["state"] == "failed" and "warm pool exhausted" in res["state_reason"]
    # It shows up as a durable alert too (OBS-04).
    alerts = client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()["items"]
    assert any(a["kind"] == "deployment_failed" and a["resource_id"] == res["id"] for a in alerts)


def _snap(rid, tid, pid, parent, service, kind, spec):
    return Snapshot(rid, tid, "wsp_" + "c" * 20, pid, parent, service, kind, "n", spec, {}, {}, "us-east-1", "shared",
                    1.0, 1, {})


def _req(op, action, res, parent=None):
    return ActionRequest(op, action, res, parent, "free", {"secret_seed": "s" * 32, "database_id": "res_" + "1" * 20})


def test_concurrent_operation_limit_refuses_before_accepting(client, dev, run, app):
    """LIM-01: concurrent operations are limited per tenant; the refusal names the limit and does not
    consume the idempotency key."""
    with app.state.platform.sessions() as db:
        from control_plane.models import Tenant

        t = db.get(Tenant, dev.tenant_id)
        t.policy = {**t.policy, "limit_overrides": {"max_concurrent_operations": 1}}
        db.commit()
    client.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "one"}, headers=dev.h)
    r = client.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "two"},
                    headers=dev.headers(key="second"))
    err = r.json()["error"]
    assert r.status_code == 429 and err["details"]["limit_name"] == "concurrent_operations" and err["next_step"]
    run()
    r = client.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "two"},
                    headers=dev.headers(key="second"))
    assert r.status_code == 202 and r.json()["replayed"] is False


def test_two_processes_starting_together_both_keep_the_schedules(platform, monkeypatch):
    """The API and a controller replica start at once: both find a schedule missing and insert it.
    The one that loses on the key must start anyway (a load test's controller exited on it)."""
    from sqlalchemy import select as _select
    from sqlalchemy.orm import Session

    from control_plane.models import Schedule

    Controller(platform)  # the first process: the rows exist now
    with platform.sessions() as db:
        before = sorted(db.scalars(_select(Schedule.id)))
    assert before
    real_get = Session.get

    def racing_get(self, entity, ident, *a, **k):  # the second process looked before the first committed
        return None if entity is Schedule else real_get(self, entity, ident, *a, **k)

    monkeypatch.setattr(Session, "get", racing_get)
    Controller(platform)  # must not raise
    monkeypatch.setattr(Session, "get", real_get)
    with platform.sessions() as db:
        assert sorted(db.scalars(_select(Schedule.id))) == before
