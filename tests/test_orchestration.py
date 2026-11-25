"""Cross-engine orchestration as a durable, Temporal-style workflow.

Acceptance (engine orchestration): the control plane starts dependent engines in the declared
order, shows progress under one operation ID, and reports Ready only when every required engine
passes its readiness check. Enable Vector on EC; interrupt the operation after EC is ready but
before Vector is; the customer sees which step is pending; retrying completes Vector setup on the
existing EC allocation, with no duplicate charge.
"""
from sqlalchemy import select

from control_plane import clock
from control_plane.models import LedgerEntry, Operation
from control_plane.operations import SimulatedCrash


def drive(run, rounds: int = 30):
    """Run the controller, letting time pass for waits (readiness probes) between passes."""
    for _ in range(rounds):
        run()
        clock.advance(2)


def op_of(client, dev, op_id):
    r = client.get(f"/v1/operations/{op_id}", headers=dev.h)
    assert r.status_code == 200, r.text
    return r.json()


def ec_charges(app, pid):
    with app.state.platform.sessions() as db:
        return list(db.scalars(select(LedgerEntry).where(LedgerEntry.project_id == pid,
                                                         LedgerEntry.unit == "ec.allocation")))


def services(client, dev, pid):
    return {s["service"]: s for s in client.get(f"/v1/projects/{pid}/services", headers=dev.h).json()["items"]}


def test_enabling_vector_starts_ec_first_under_one_operation(client, dev, run, app):
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "vector"}, headers=dev.h)
    assert r.status_code == 202, r.text
    op_id = r.json()["operation"]["id"]
    assert [s["name"] for s in r.json()["operation"]["steps"]] == \
        ["ec: start", "vector: start", "all engines: readiness check"]
    assert set(services(client, dev, pid)) >= {"ec", "vector"}       # both appear at once, creating
    drive(run)
    op = op_of(client, dev, op_id)
    assert op["state"] == "succeeded" and op["pending_step"] is None
    svcs = services(client, dev, pid)
    assert svcs["ec"]["state"] == svcs["vector"]["state"] == "ready"
    assert svcs["vector"]["outputs"]["ec_allocation_id"] == svcs["ec"]["outputs"]["allocation_id"]
    assert op["result"]["ready"] == ["ec", "vector"]
    # The timeline shows EC finished before Vector started.
    ev = client.get(f"/v1/operations/{op_id}/events", headers=dev.h).json()["events"]
    order = [(e["step"], e["event"]) for e in ev if e["event"] in ("started", "completed")]
    assert order.index(("ec: start", "completed")) < order.index(("vector: start", "started"))
    assert any(e["event"] == "waiting" for e in ev)                  # readiness probes, recorded
    assert len(ec_charges(app, pid)) == 1


def test_interrupted_after_ec_is_ready_then_retried_reuses_the_allocation_and_charges_once(client, dev, run, app):
    """The acceptance test: interrupt after EC is ready, before Vector is; see the pending step;
    retry the same operation; Vector completes on the existing EC allocation; one EC charge."""
    pid, _ = dev.create_project(run=run)
    platform = app.state.platform
    ec, vector = platform.registry.get("ec"), platform.registry.get("vector")
    vector.hold.add(pid)                    # Vector's readiness check doesn't pass yet ...
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "vector"}, headers=dev.h)
    op_id = r.json()["operation"]["id"]
    drive(run, 10)
    op = op_of(client, dev, op_id)
    assert op["state"] == "running"
    assert op["steps"][0]["state"] == "done" and services(client, dev, pid)["ec"]["state"] == "ready"
    assert op["pending_step"] == "vector: start"                     # the customer sees what's pending
    assert op["steps"][1]["state"] == "waiting" and "readiness" in op["steps"][1]["waiting_for"]
    alloc = services(client, dev, pid)["ec"]["outputs"]["allocation_id"]
    assert len(ec_charges(app, pid)) == 1

    # ... and then Vector's setup is interrupted: it fails.
    vector.hold.discard(pid)
    vector.fail_next[pid] = "vector index build interrupted"
    with platform.sessions() as db:                                  # make it re-apply, which fails
        from control_plane.models import Resource

        v = db.scalars(select(Resource).where(Resource.project_id == pid, Resource.service == "vector")).first()
        v.observed = {**v.observed, "error": "index build interrupted"}
        db.commit()
    drive(run, 10)
    op = op_of(client, dev, op_id)
    assert op["state"] == "failed"
    assert op["pending_step"] == "vector: start"                     # where it stopped
    assert [s["state"] for s in op["steps"]][:2] == ["done", "error"]
    assert "interrupted" in op["steps"][1]["last_error"]
    svcs = services(client, dev, pid)
    assert svcs["ec"]["state"] == "ready" and svcs["vector"]["state"] == "failed"   # EC kept
    ec_creates = [c for c in ec.calls if c[2] == "create"]

    # Retry the same operation: it resumes at Vector; EC's step isn't run again.
    r = client.post(f"/v1/operations/{op_id}:retry", headers=dev.h)
    assert r.status_code == 200, r.text
    assert r.json()["id"] == op_id and r.json()["state"] == "running"
    drive(run)
    op = op_of(client, dev, op_id)
    assert op["state"] == "succeeded" and op["result"]["retries"] == 1
    svcs = services(client, dev, pid)
    assert svcs["vector"]["state"] == "ready" and svcs["ec"]["outputs"]["allocation_id"] == alloc
    assert svcs["vector"]["outputs"]["ec_allocation_id"] == alloc    # on the existing allocation
    assert [c for c in ec.calls if c[2] == "create"] == ec_creates   # EC was not set up again
    assert len(ec_charges(app, pid)) == 1                            # and not charged again
    ev = [e["event"] for e in client.get(f"/v1/operations/{op_id}/events", headers=dev.h).json()["events"]
          if e["step"] == "vector: start"]
    assert "failed" in ev and "retried" in ev and ev[-1] == "completed"


def test_a_crash_between_engines_resumes_at_the_pending_step_without_a_second_charge(client, dev, run, app):
    """The controller dies just as EC's step finishes, before it is recorded: the operation resumes
    under the same ID when the lease expires, and EC ends with one allocation and one charge."""
    pid, _ = dev.create_project(run=run)
    platform = app.state.platform
    crashed = []

    def crash(op, step):
        if step == "ec: start" and not crashed:
            crashed.append(op.id)
            raise SimulatedCrash()

    eng = app.state.controller.engine
    eng.fault_hook = crash
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "vector"}, headers=dev.h)
    op_id = r.json()["operation"]["id"]
    try:
        drive(run, 5)
    except SimulatedCrash:
        pass
    eng.fault_hook = None
    clock.advance(120)                      # the dead worker's lease expires
    drive(run)
    op = op_of(client, dev, op_id)
    assert crashed and op["state"] == "succeeded"
    assert services(client, dev, pid)["vector"]["state"] == "ready"
    # The crash came before EC's step was recorded, so that step ran again, as an activity does in
    # Temporal: at least once. It is idempotent: the same EC resource and allocation, one charge.
    creates = [c for c in platform.registry.get("ec").calls if c[2] == "create"]
    assert len({c[1] for c in creates}) == 1 and len({c[0] for c in creates}) == 1
    svcs = services(client, dev, pid)
    assert svcs["vector"]["outputs"]["ec_allocation_id"] == svcs["ec"]["outputs"]["allocation_id"]
    assert len(ec_charges(app, pid)) == 1


def test_ready_only_when_every_engine_passes_its_readiness_check(client, dev, run, app):
    pid, _ = dev.create_project(run=run)
    app.state.platform.registry.get("ec").hold.add(pid)
    op_id = client.post(f"/v1/projects/{pid}/services", json={"service": "vector"},
                        headers=dev.h).json()["operation"]["id"]
    drive(run, 10)
    op = op_of(client, dev, op_id)
    assert op["state"] == "running" and op["pending_step"] == "ec: start"
    assert services(client, dev, pid)["vector"]["state"] == "creating"   # not started before EC
    assert not [c for c in app.state.platform.registry.get("vector").calls if c[2] == "create"]


def test_only_a_failed_operation_can_be_retried(client, dev, run):
    pid, _ = dev.create_project(run=run)
    op_id = client.post(f"/v1/projects/{pid}/services", json={"service": "ec"}, headers=dev.h).json()["operation"]["id"]
    drive(run)
    r = client.post(f"/v1/operations/{op_id}:retry", headers=dev.h)
    assert r.status_code == 409 and "only a failed operation" in r.json()["error"]["message"]
    with client.app.state.platform.sessions() as db:
        assert db.get(Operation, op_id).state == "succeeded"


def test_workflow_and_engine_metrics_show_a_stuck_step(client, dev, run, app, settings):
    """What CPWorkflowStepStuck and CPEngineSetupsFailing read: a step waiting on an engine's
    readiness, its age, and engines by state."""
    import dataclasses

    from fastapi.testclient import TestClient

    from control_plane import create_app, metrics

    a = create_app(dataclasses.replace(settings, metrics_token="mt"))
    with TestClient(a) as c:
        from tests.conftest import Dev

        d = Dev(c, c.post("/v1/signup", json={"email": "m@x.example", "name": "M"}).json())
        ctl = a.state.controller
        ctl.run_until_idle(50)
        pid, _ = d.create_project(run=lambda: ctl.run_until_idle(100))
        a.state.platform.registry.get("vector").hold.add(pid)
        c.post(f"/v1/projects/{pid}/services", json={"service": "vector"}, headers=d.h)
        for _ in range(10):
            ctl.run_until_idle(100)
            clock.advance(60)
        metrics._cache.clear()
        text = c.get("/metrics", headers={"Authorization": "Bearer mt"}).text
        vals = {line.rsplit(" ", 1)[0]: float(line.rsplit(" ", 1)[1]) for line in text.splitlines()
                if line and not line.startswith("#")}
        assert vals['cp_operation_steps{state="waiting"}'] == 1
        assert vals["cp_operation_step_oldest_age_seconds"] >= 500
        assert vals['cp_engines{service="ec",state="ready"}'] == 1
        assert vals['cp_engines{service="vector",state="creating"}'] == 1


def test_retrying_a_failed_operation_never_lowers_the_failed_counter(client, dev, run, app, settings):
    """cp_operations_finished_total is a counter: CPOperationsFailing takes increase() of it. If a
    retry took a failure off it, Prometheus would read the drop as a reset and count every failed
    operation again, firing the alert (as two offboarding retries on staging did)."""
    import dataclasses

    from fastapi.testclient import TestClient

    from control_plane import create_app, metrics

    a = create_app(dataclasses.replace(settings, metrics_token="mt"))
    with TestClient(a) as c:
        from tests.conftest import Dev

        d = Dev(c, c.post("/v1/signup", json={"email": "f@x.example", "name": "F"}).json())
        ctl = a.state.controller
        ctl.run_until_idle(50)
        pid, _ = d.create_project(run=lambda: ctl.run_until_idle(100))

        def failed():
            metrics._cache.clear()
            text = c.get("/metrics", headers={"Authorization": "Bearer mt"}).text
            line = next(x for x in text.splitlines() if x.startswith('cp_operations_finished_total{state="failed"}'))
            return float(line.rsplit(" ", 1)[1])

        before = failed()
        a.state.platform.registry.get("ec").fail_next[pid] = "no capacity"
        op_id = c.post(f"/v1/projects/{pid}/services", json={"service": "ec"}, headers=d.h).json()["operation"]["id"]
        for _ in range(30):
            ctl.run_until_idle(100)
            clock.advance(2)
        assert c.get(f"/v1/operations/{op_id}", headers=d.h).json()["state"] == "failed"
        assert failed() == before + 1
        assert c.post(f"/v1/operations/{op_id}:retry", headers=d.h).status_code == 200
        assert failed() == before + 1                     # running again: the failure still counts
        for _ in range(30):
            ctl.run_until_idle(100)
            clock.advance(2)
        assert c.get(f"/v1/operations/{op_id}", headers=d.h).json()["state"] == "succeeded"
        assert failed() == before + 1                     # and after it succeeds
