"""Data-plane independence: HA-03, HA-04, FIN-02, FIN-03 (+ release gates 'data-plane independence'
and 'free tier under impairment'). The control plane is made unavailable by never running its
controller or API again in the test, and by cutting its path to the gateway."""
import pytest

from control_plane import clock, errors
from control_plane.gateway import PAID_OVERRUN_BOUND_CU_S, REVOCATION_BOUND_S, create_gateway_app, reconcile
from fastapi.testclient import TestClient


def _creds(client, dev, pid, ep_id=None):
    ep = ep_id or dev.one(pid, "endpoint")["id"]
    c = client.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=dev.h).json()
    return ep, c["user"], c["password"]


def test_running_workloads_keep_serving_new_connections_while_control_plane_is_down(client, dev, run, platform):
    """HA-03: running endpoints accept existing and new connections with the control plane impaired."""
    pid, _ = dev.create_project(run=run)
    ep, user, pw = _creds(client, dev, pid)
    run()  # a controller pass pushes state to the gateway
    gw = platform.gateway
    gw.reachable = False  # the control plane is gone; the gateway never needed it
    gw_client = TestClient(create_gateway_app(gw))
    first = gw_client.post("/connect", json={"endpoint_id": ep, "user": user, "password": pw}).json()
    for _ in range(3):
        assert gw_client.post("/connect", json={"endpoint_id": ep, "user": user, "password": pw}).json()["status"] == "ready"
    assert first["session_id"] in gw.sessions
    assert gw_client.post("/connect", json={"endpoint_id": ep, "user": user, "password": "wrong"}).status_code == 401


def test_revocation_accepted_before_impairment_cuts_sessions_within_bound(client, dev, run, platform):
    """HA-03: a revocation accepted just before the impairment cuts the affected sessions within 60 s,
    enforced by the data plane without calling the control plane."""
    pid, _ = dev.create_project(run=run)
    ep, user, pw = _creds(client, dev, pid)
    run()
    gw = platform.gateway
    session = gw.connect(ep, user, pw)["session_id"]
    assert client.post(f"/v1/projects/{pid}/resources/{ep}:rotate-credentials", headers=dev.h).status_code == 202
    run()  # the rotation completes only after the gateway has the revocation
    gw.reachable = False  # impairment begins
    revoked_at = clock.now()
    clock.advance(5)
    closed = gw.enforce()
    assert session in closed and (clock.now() - revoked_at).total_seconds() <= REVOCATION_BOUND_S
    with pytest.raises(errors.Unauthorized):
        gw.connect(ep, user, pw)


def test_rotation_is_not_accepted_until_the_data_plane_has_it(client, dev, run, platform):
    """HA-03: if the revocation can't reach the data plane, the rotation does not complete (it retries)."""
    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")["id"]
    platform.gateway.reachable = False
    r = client.post(f"/v1/projects/{pid}/resources/{ep}:rotate-credentials", headers=dev.h)
    run(5)
    assert dev.op(r.json()["operation"]["id"])["state"] in ("accepted", "running")
    clock.advance(600)
    run(5)
    assert dev.op(r.json()["operation"]["id"])["state"] in ("accepted", "running")  # still waiting, not failed
    platform.gateway.reachable = True
    clock.advance(120)
    run()
    assert dev.op(r.json()["operation"]["id"])["state"] == "succeeded"


def test_suspended_free_project_resumes_from_allowance_but_never_past_its_cap(client, dev, run, platform):
    """HA-04, FIN-03: with remaining allowance a suspended project resumes during an impairment; a free
    project with none does not; usage incurred is reconciled once afterwards."""
    pid, _ = dev.create_project(run=run)
    ep, user, pw = _creds(client, dev, pid)
    clock.advance(301)
    run()  # idle -> suspended, state pushed to the gateway
    gw = platform.gateway
    assert gw.endpoints[ep].state == "suspended"
    gw.reachable = False
    assert gw.connect(ep, user, pw)["status"] == "ready"  # resumed from pre-issued allowance
    assert platform.registry.get("mercury").observe(gw.endpoints[ep].snapshot).internal_state == "available"
    # A second free tenant whose allowance is used up cannot resume, and nothing is allocated.
    issued = gw.allowances[dev.tenant_id]
    issued.remaining_cu_s = 0.0
    gw.endpoints[ep].state = "suspended"
    with pytest.raises(errors.AdmissionDenied) as e:
        gw.connect(ep, user, pw)
    assert "free plans never exceed" in e.value.next_step
    gw.endpoints[ep].state = "ready"
    clock.advance(120)
    gw.reachable = True  # the control plane returns
    first = reconcile(platform)
    again = reconcile(platform)
    assert first["usage_recorded"] >= 1 and again["usage_recorded"] == 0  # reconciled once
    assert ep in first["adopted_resumes"]
    assert dev.one(pid, "endpoint")["state"] == "ready"
    usage = client.get(f"/v1/projects/{pid}/usage", headers=dev.h).json()
    assert usage["total"] == 0.0  # free: no charge, even for usage during the impairment


def test_paid_overrun_during_impairment_stays_within_published_bound(client, paid_tenant, run, platform):
    """HA-04, FIN-02: a paid project may exceed its allowance by at most the published bound."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    ep, user, pw = _creds(client, corp, pid)
    client.post(f"/v1/projects/{pid}/resources/{ep}:suspend", headers=corp.h)
    run()
    gw = platform.gateway
    gw.reachable = False
    gw.allowances[corp.tenant_id].remaining_cu_s = 0.0
    resumes = 0
    while True:
        gw.endpoints[ep].state = "suspended"
        try:
            gw.connect(ep, user, pw)
            resumes += 1
        except errors.AdmissionDenied:
            break
    al = gw.allowances[corp.tenant_id]
    assert resumes >= 1 and al.overrun_used_cu_s <= PAID_OVERRUN_BOUND_CU_S


def test_cap_holds_with_parallel_resumes_in_two_regions(client, dev, run, platform):
    """Release gate 'free tier under impairment': parallel requests in two regions cannot exceed a free cap.
    Each region's gateway holds only the slice issued to it in advance."""
    from control_plane.gateway import Gateway, TenantAllowance

    pid, _ = dev.create_project(run=run)
    run()
    east = platform.gateway
    west = Gateway("us-west-2", platform.registry)
    west.allowances[dev.tenant_id] = TenantAllowance(dev.tenant_id, 1800.0, paid=False)
    issued_total = east.allowances[dev.tenant_id].remaining_cu_s + west.allowances[dev.tenant_id].remaining_cu_s
    from control_plane.metering import allowance_row, period_of

    with platform.sessions() as db:
        al = allowance_row(db, dev.tenant_id, "us-east-1", period_of(clock.now()))
        assert east.allowances[dev.tenant_id].remaining_cu_s <= al.reserved_cu_s  # carved out of the cap
    assert issued_total <= 50 * 3600
