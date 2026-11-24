"""Suspension, offboarding, residency and compliance: TEN-05, CX-10, DAT-05, CMP-03, CMP-04."""
import dataclasses
from pathlib import Path

from fastapi.testclient import TestClient

from control_plane import clock, create_app
from control_plane.compliance import CONTROLS
from tests.conftest import Dev, auth

ROOT = Path(__file__).resolve().parents[1]


def test_suspension_blocks_chargeable_work_shows_reason_and_keeps_export_open(client, dev, run, admin):
    """TEN-05: suspension blocks new chargeable work, shows the reason and keeps the export path open."""
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    run()
    br = dev.one(pid, "branch")
    b = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=dev.h).json()["backup"]
    run()
    client.patch(f"/v1/tenants/{dev.tenant_id}", json={"state": "suspended", "state_reason": "payment overdue"},
                 headers=admin)
    t = client.get(f"/v1/tenants/{dev.tenant_id}", headers=dev.h).json()
    assert t["state"] == "suspended" and t["state_reason"] == "payment overdue"
    r = client.post(f"/v1/projects/{pid}:resume", headers=dev.h)
    assert r.status_code == 402 and "suspended" in r.json()["error"]["message"]
    assert client.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "more"},
                       headers=dev.h).status_code == 409
    assert client.get(f"/v1/projects/{pid}/backups/{b['id']}/download", headers=dev.h).status_code == 200
    assert client.get(f"/v1/tenants/{dev.tenant_id}/audit/export", headers=dev.h).status_code == 200


def test_offboarding_lists_dependencies_and_export_outlives_credentials(client, dev, run):
    """TEN-05, CX-10: offboarding lists dependencies first, exports audit and usage, revokes keys and
    delegations, releases snapshots and tracks deletion; the final report separates deleted, retained
    and settled."""
    pid, _ = dev.create_project(run=run)
    plan = client.get(f"/v1/tenants/{dev.tenant_id}/offboarding-plan", headers=dev.h).json()
    assert plan["projects"][0]["id"] == pid and plan["endpoints"] == 1 and plan["credentials"] >= 1
    op = client.post(f"/v1/tenants/{dev.tenant_id}:offboard", headers=dev.h).json()["operation"]["id"]
    run()
    report = client.get(f"/v1/operations/{op}", headers=auth("test-admin-token")).json()["result"]["report"]
    assert set(report) >= {"deleted", "retained", "settled", "notice", "exports", "deletion_tracking"}
    assert client.get("/v1/whoami", headers=dev.h).status_code == 401
    bundle = client.get(report["exports"]["audit_and_usage"]).json()  # no credentials needed
    assert bundle["tenant_id"] == dev.tenant_id and bundle["audit"] and "lines" in bundle["usage"]
    assert report["deletion_tracking"]["backups_pending_deletion"]
    clock.advance(31 * 24 * 3600)
    assert client.get(report["exports"]["audit_and_usage"]).status_code == 401  # export window closed


def test_deleted_tenant_cannot_reappear_after_a_restore(tmp_path, settings):
    """TEN-05: a deleted tenant or project can't reappear with active credentials, routes, snapshots or
    billing after a restore of the control plane from an older snapshot."""
    from control_plane.rebuild import rebuild

    s = dataclasses.replace(settings, database_url=f"sqlite:///{tmp_path}/cp.db",
                            directory_url=f"sqlite:///{tmp_path}/directory.db")
    app = create_app(s)
    c, run = TestClient(app), app.state.controller.run_until_idle
    r = c.post("/v1/signup", json={"email": "gone@x.example", "name": "Gone"})
    run()
    dev = Dev(c, r.json())
    pid, _ = dev.create_project("doomed", run=run)
    old_pk = c.get(f"/v1/projects/{pid}", headers=dev.h).json()["publishable_key"]
    # A backup taken before offboarding: SQLite's backup API, which includes writes still in the WAL
    # (a plain file copy of a live database doesn't).
    import sqlite3

    with sqlite3.connect(tmp_path / "cp.db") as live, sqlite3.connect(tmp_path / "snapshot.db") as snap:
        live.backup(snap)
    c.post(f"/v1/tenants/{dev.tenant_id}:offboard", headers=dev.h)
    run()
    # Disaster: the regional store is restored from the older snapshot.
    rebuild(f"sqlite:///{tmp_path}/snapshot.db", f"sqlite:///{tmp_path}/restored.db", s)
    restored = create_app(dataclasses.replace(s, database_url=f"sqlite:///{tmp_path}/restored.db"))
    rc = TestClient(restored)
    assert rc.get("/v1/whoami", headers=dev.h).status_code == 401  # no active credentials
    assert rc.get(f"/v1/projects/{pid}", headers=auth(old_pk)).status_code == 401  # no route for the old key
    with restored.state.platform.sessions() as db:
        from control_plane.models import Project, Resource, Tenant

        assert db.get(Tenant, dev.tenant_id).state == "deleted"
        assert db.get(Project, pid).deleted_at is not None
        assert all(r.deleted_at is not None and r.current_cu == 0 for r in db.query(Resource).filter_by(project_id=pid))
    restored.state.controller.run_until_idle()  # nothing to meter: no billing resumes


def test_residency_evidence_matches_approved_locations(client, dev, run, settings):
    """CMP-03: data, backups, logs and usage stay in the home region and approved recovery locations."""
    pid, _ = dev.create_project(run=run)
    clock.advance(120)
    run()
    client.get(f"/v1/projects/{pid}/logs", headers=dev.h)
    r = client.get(f"/v1/projects/{pid}/residency", headers=dev.h).json()
    assert r["compliant"] and r["approved_locations"] == ["us-east-1"]
    assert r["kept_in"]["data"] == ["us-east-1"] and r["kept_in"]["backups"] == ["us-east-1"]
    assert r["kept_in"]["usage"] == ["us-east-1"] and r["kept_in"]["logs"] == ["us-east-1"]


def test_control_mapping_complete_and_evidence_on_request(client, dev, run, admin):
    """CMP-04: control mapping is complete and evidence for each control can be produced on request."""
    pid, _ = dev.create_project(run=run)
    client.get(f"/v1/projects/{pid}", headers=auth("cpk_bogus_token"))  # a denial for the access evidence
    client.post("/v1/platform/drills", json={"scenario": "zone_loss"}, headers=admin)
    m = client.get("/v1/platform/compliance/controls", headers=admin).json()["controls"]
    assert len(m) == len(CONTROLS) and all(c["soc2"] and c["iso27001"] and c["implemented_by"] for c in m)
    for c in m:
        for impl in c["implemented_by"]:
            assert (ROOT / impl.split(":")[0]).exists(), impl
    ev = client.get("/v1/platform/compliance/evidence", headers=admin).json()["items"]
    assert {e["control"] for e in ev} == {c["id"] for c in m}
    by_id = {e["control"]: e["evidence"] for e in ev}
    assert by_id["CP-LG-1"]["audit_events"] > 0 and by_id["CP-BC-2"]["tests"]
    assert by_id["CP-CR-1"]["backups_unencrypted"] == 0
