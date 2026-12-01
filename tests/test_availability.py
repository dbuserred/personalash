"""Availability measurement and recovery drills: HA-01, HA-09, HA-10."""
import pytest

from control_plane import drills


def test_availability_counts_server_errors_and_slow_requests_not_customer_errors(client, dev, run, admin, platform, app):
    """HA-01: availability is the share of valid requests returning without a server error within their
    latency target, per region and function class, excluding customer error."""
    pid, _ = dev.create_project(run=run)
    for _ in range(20):
        assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 200
    for _ in range(5):
        assert client.get("/v1/projects/prj_" + "0" * 20, headers=dev.h).status_code == 404  # customer error
    client.get(f"/v1/projects/{pid}/usage", headers=dev.h)  # standard class
    # The real requests above are measured against real latency targets, so on a slow machine one
    # of them can legitimately miss its target. Count what the controlled observations below add.
    before = client.get("/v1/platform/availability", headers=admin).json()["classes"]["critical"]
    for _ in range(3):
        app.state.sli.observe(f"/v1/projects/{pid}", "GET", 200, elapsed_ms=1)  # good
    app.state.sli.observe(f"/v1/projects/{pid}", "GET", 404, elapsed_ms=1)  # customer error: still good
    app.state.sli.observe(f"/v1/projects/{pid}", "GET", 200, elapsed_ms=5000)  # too slow: not good
    app.state.sli.observe(f"/v1/projects/{pid}", "POST", 503, elapsed_ms=10)  # server error
    rep = client.get("/v1/platform/availability", headers=admin).json()
    crit = rep["classes"]["critical"]
    # Between the two reports only these observations land (the report itself is not a measured
    # function): the customer error is excluded, the slow read and the server error are not good.
    assert crit["requests"] - before["requests"] == 5
    assert crit["good"] - before["good"] == 3
    assert 0 < crit["availability"] < 1
    assert rep["classes"]["standard"]["requests"] >= 1
    # This test region has no recovery pair, so it states its lower target.
    assert crit["target"] == 0.995 and "no qualified recovery pair" in rep["note"]
    # The month's own length: assuming 30 days failed in every 31-day month (1 December).
    import calendar

    year, month = (int(x) for x in rep["month"].split("-"))
    days = calendar.monthrange(year, month)[1]
    assert crit["error_budget_minutes"] == round(0.005 * days * 24 * 60, 2)


def test_customer_sees_commitment_and_measured_availability(client, dev, run):
    """HA-10: every plan states its commitment; measured availability is available to the customer for
    their region."""
    dev.create_project(run=run)
    r = client.get(f"/v1/tenants/{dev.tenant_id}/availability", headers=dev.h).json()
    assert "No availability commitment" in r["commitment"] and r["region"] == "us-east-1"
    assert set(r["measured"]) == {"critical", "standard"}


@pytest.mark.parametrize("scenario", drills.SCENARIOS)
def test_recovery_drills_pass_and_are_recorded(client, admin, scenario):
    """HA-09: each region has a passing recovery test, with results recorded against the targets."""
    r = client.post("/v1/platform/drills", json={"scenario": scenario}, headers=admin).json()
    assert r["passed"], r
    assert set(r["targets"]) <= set(r["measured"])  # every target was measured
    rec = client.get("/v1/platform/recovery-tests", headers=admin).json()
    assert rec["record"]["scenarios"][scenario]["current"] is True


def test_launch_ready_needs_every_scenario_and_failed_drills_are_recorded(client, admin, monkeypatch):
    rec = client.get("/v1/platform/recovery-tests", headers=admin).json()["record"]
    assert rec["launch_ready"] is False
    monkeypatch.setattr(drills, "ISOLATE", False)  # the injected failure lives in this process
    monkeypatch.setitem(drills.RUNNERS, "zone_loss", lambda s, d: (_ for _ in ()).throw(RuntimeError("injected")))
    r = client.post("/v1/platform/drills", json={"scenario": "zone_loss"}, headers=admin).json()
    assert r["passed"] is False and "injected" in r["details"]["error"]
    for s in drills.SCENARIOS:
        if s != "zone_loss":
            client.post("/v1/platform/drills", json={"scenario": s}, headers=admin)
    assert client.get("/v1/platform/recovery-tests", headers=admin).json()["record"]["launch_ready"] is False


def test_a_drill_leaves_the_live_clock_alone(client, admin):
    """A drill moves time inside its sandbox (dependency_loss holds usage for minutes). Run from the
    live API, it must not move the clock every other request in this process uses."""
    from control_plane import clock

    before = clock._offset
    r = client.post("/v1/platform/drills", json={"scenario": "dependency_loss"}, headers=admin).json()
    assert r["passed"], r
    assert clock._offset == before


def test_a_drill_process_that_dies_is_recorded_as_failed(client, admin, monkeypatch):
    monkeypatch.setattr(drills, "DRILL_TIMEOUT_S", 600)
    monkeypatch.setattr(drills, "_child", _die)
    r = client.post("/v1/platform/drills", json={"scenario": "zone_loss"}, headers=admin).json()
    assert r["passed"] is False and "without a result" in r["details"]["error"]


def _die(*_):
    import os

    os._exit(3)


@pytest.mark.parametrize("isolate", [True, False])
def test_drills_build_their_own_schema_when_the_deployment_does_not_auto_migrate(settings, isolate, monkeypatch):
    """Under Helm, migrations run as a hook and the processes start with CP_AUTO_MIGRATE=0. A
    drill's sandbox stores are new, so it must migrate them itself."""
    import dataclasses

    from control_plane import create_app

    monkeypatch.setattr(drills, "ISOLATE", isolate)
    app = create_app(settings)  # migrates the live store
    live = dataclasses.replace(settings, auto_migrate=False)
    app.state.platform.settings = live
    rec = drills.run_drill(app.state.platform, "zone_loss")
    assert rec.passed, rec.details
