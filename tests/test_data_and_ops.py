"""Backups, observability, recovery, offboarding, compliance:
DAT-01, DAT-03, DAT-04, DAT-05, OBS-01..04, HA-11, TEN-05, CX-10, SUB-06, CMP-01, CMP-05, CMP-06."""
import json
from pathlib import Path

from sqlalchemy import select

from control_plane import clock
from control_plane.models import Backup, Resource


def test_automatic_backup_without_setup_and_retention(client, dev, run, platform):
    """DAT-01: a new project shows its first backup within the plan's interval; old ones are removed;
    backups are encrypted, tenant-scoped and metered."""
    pid, _ = dev.create_project(run=run)
    br = dev.one(pid, "branch")
    backups = client.get(f"/v1/projects/{pid}/backups", headers=dev.h).json()["items"]
    assert len(backups) == 1 and backups[0]["kind"] == "automatic" and backups[0]["encrypted"]
    with platform.sessions() as db:
        b = db.get(Backup, backups[0]["id"])
        raw = Path(b.artifact["path"]).read_bytes()
    # Encrypted at rest (CMP-01): real Fernet ciphertext under the platform key, plaintext nowhere in it.
    plain = platform.vault.decrypt(raw)
    assert raw.startswith(b"gAAAAA") and plain and plain not in raw
    usage = client.get(f"/v1/projects/{pid}/usage", headers=dev.h).json()
    assert any(line["unit"] == "backup.byte_hour" for line in usage["lines"])
    clock.advance(24 * 3600 + 10)  # free: daily, kept one day
    client.post(f"/v1/projects/{pid}:resume", headers=dev.h)
    run()
    after = client.get(f"/v1/projects/{pid}/backups", headers=dev.h).json()["items"]
    assert backups[0]["id"] not in [x["id"] for x in after]
    assert not Path(b.artifact["path"]).exists()
    assert any(x["resource_id"] == br["id"] for x in after)


def test_restore_into_new_branch_and_overwrite_needs_confirmation(client, dev, run, platform):
    """DAT-03: restore is an operation from every client; into a new branch by default; overwrite
    without confirmation is refused, and with it, audited."""
    pid, _ = dev.create_project(run=run)
    br = dev.one(pid, "branch")
    bid = client.get(f"/v1/projects/{pid}/backups", headers=dev.h).json()["items"][0]["id"]
    r = client.post(f"/v1/projects/{pid}/backups/{bid}:restore", json={"name": "restored"},
                    headers=dev.headers("console", "restore-1"))
    assert r.status_code == 202 and r.json()["operation"]["type"] == "backup.restore"
    same = client.post(f"/v1/projects/{pid}/backups/{bid}:restore", json={"name": "restored"},
                       headers=dev.headers("api", "restore-1"))
    assert same.json()["operation"]["id"] == r.json()["operation"]["id"]
    run()
    new = dev.one(pid, "branch", "restored")
    assert new["state"] == "ready" and new["observed"]["restored_from"] == bid and new["parent_id"] == br["parent_id"]
    refused = client.post(f"/v1/projects/{pid}/backups/{bid}:restore", json={"target": "overwrite"}, headers=dev.h)
    assert refused.status_code == 412 and "confirmation" in refused.json()["error"]["message"]
    ok = client.post(f"/v1/projects/{pid}/backups/{bid}:restore", json={"target": "overwrite", "confirm": True},
                     headers=dev.h)
    assert ok.status_code == 202
    run()
    audit = client.get(f"/v1/tenants/{dev.tenant_id}/audit", params={"action": "backup.restore.overwrite"},
                       headers=dev.h).json()["items"]
    assert audit and audit[0]["result"] == "confirmed"


def test_backups_cannot_be_listed_or_restored_across_tenants(client, signup, run):
    """DAT-01: a backup cannot be listed or restored from another tenant."""
    a, b = signup(), signup()
    pa, _ = a.create_project(run=run)
    pb, _ = b.create_project(run=run)
    bid = client.get(f"/v1/projects/{pa}/backups", headers=a.h).json()["items"][0]["id"]
    assert client.get(f"/v1/projects/{pa}/backups", headers=b.h).status_code == 404
    assert client.post(f"/v1/projects/{pb}/backups/{bid}:restore", json={}, headers=b.h).status_code == 404
    assert client.get(f"/v1/projects/{pb}/backups/{bid}/download", headers=b.h).status_code == 404


def test_backup_coverage_by_service(client, dev, run):
    """DAT-04: each enabled service's coverage and recovery point in one place, including what isn't covered."""
    pid, _ = dev.create_project(run=run)
    for svc in ("auth", "storage"):
        client.post(f"/v1/projects/{pid}/services", json={"service": svc}, headers=dev.h)
    run()
    cov = {c["service"]: c for c in client.get(f"/v1/projects/{pid}/backup-coverage", headers=dev.h).json()["items"]}
    assert cov["mercury"]["covers"] == ["database rows", "schema", "sequences"] and cov["mercury"]["recovery_point_s"] == 0
    assert cov["auth"]["covers"] == ["app users", "auth configuration"] and cov["storage"]["covers"] == ["stored files"]


def test_deleted_project_backups_expire_after_retention_unless_legal_hold(client, dev, run, platform):
    """DAT-05: backups follow deletion after the published retention, unless a legal hold applies."""
    pid, _ = dev.create_project(run=run)
    br = dev.one(pid, "branch")
    client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=dev.h)
    run()
    ids = [b["id"] for b in client.get(f"/v1/projects/{pid}/backups", headers=dev.h).json()["items"]]
    with platform.sessions() as db:
        db.get(Backup, ids[0]).legal_hold = True
        db.commit()
    client.delete(f"/v1/projects/{pid}", headers=dev.h)
    run()
    clock.advance(24 * 3600 + 5)
    run()
    with platform.sessions() as db:
        rows = {b.id: b for b in db.scalars(select(Backup).where(Backup.project_id == pid))}
    assert rows[ids[0]].deleted_at is None and all(rows[i].deleted_at is not None for i in ids[1:])


def test_project_health_shows_degraded_service_incident_and_freshness(client, dev, run, admin, platform):
    """OBS-01: which service, since when, whether a platform incident applies, with last-updated times."""
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.h)
    run()
    ep = dev.one(pid, "endpoint")
    with platform.sessions() as db:
        from control_plane.states import transition

        transition(db.get(Resource, ep["id"]), "degraded", "replica lag")
        db.commit()
    client.post("/v1/platform/incidents", json={"region": "us-east-1", "title": "Storage latency",
                                                "services": ["mercury"]}, headers=admin)
    views = [client.get(f"/v1/projects/{pid}/health", headers=dev.headers(c)).json() for c in ("console", "cli")]
    h = views[0]
    mercury = next(s for s in h["services"] if s["service"] == "mercury")
    assert mercury["state"] == "degraded" and mercury["affected_resources"][0]["reason"] == "replica lag"
    assert mercury["affected_resources"][0]["since"] and mercury["observed_age_s"] is not None
    assert next(s for s in h["services"] if s["service"] == "auth")["state"] == "ready"
    assert h["platform_incidents"][0]["title"] == "Storage latency"
    strip = lambda v: [{k: x for k, x in s.items() if k != "observed_age_s"} for s in v["services"]]  # noqa: E731
    assert strip(views[0]) == strip(views[1])  # identical in every client, apart from the age itself


def test_failing_request_found_in_logs_by_request_id_with_secrets_redacted(client, dev, run):
    """OBS-02: find the failing request's log entries by request ID; no secret or token appears."""
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}/resources", headers={**dev.h, "X-Request-ID": "req-123"},
                    json={"service": "mercury", "kind": "endpoint", "name": "bad", "parent_id": "res_" + "0" * 20,
                          "spec": {"password": "hunter2-very-secret"}})
    assert r.status_code == 422 and r.headers["x-request-id"] == "req-123"
    logs = client.get(f"/v1/projects/{pid}/logs", params={"request_id": "req-123"}, headers=dev.h).json()["items"]
    assert logs and logs[0]["level"] == "warn" and "422" in logs[0]["message"]
    all_logs = client.get(f"/v1/projects/{pid}/logs", headers=dev.h).text
    assert dev.token not in all_logs and "hunter2" not in all_logs
    from control_plane.observability import redact

    assert "s3cr3t" not in redact("postgresql://e_1:s3cr3t@host/db password=s3cr3t Bearer cpk_abc_defghijklmnop")


def test_metrics_alongside_limits(client, dev, run):
    """OBS-03: usage and performance metrics alongside plan limits."""
    pid, _ = dev.create_project(run=run)
    clock.advance(60)
    run()
    m = client.get(f"/v1/projects/{pid}/metrics", headers=dev.h).json()
    assert any(r["kind"] == "endpoint" and r["current_cu"] > 0 for r in m["resources"])
    assert m["usage"]["lines"] and m["limits"]


def test_alert_is_a_durable_record_ack_assign_resolve(client, dev, run, platform):
    """OBS-04: an alert raised by a failed deployment can be acknowledged, assigned, resolved and read back."""
    pid, _ = dev.create_project(run=run)
    platform.registry.get("auth").fail_next[pid] = "boom"
    client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.h)
    run()
    alert = client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()["items"][0]
    assert alert["kind"] == "deployment_failed" and alert["action_required"]
    for body in ({"action": "acknowledge"}, {"action": "assign", "assignee_id": dev.user_id},
                 {"action": "resolve", "note": "retried"}):
        client.post(f"/v1/alerts/{alert['id']}/actions", json=body, headers=dev.h)
    final = client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()["items"][0]
    assert final["state"] == "resolved" and final["assignee_id"] == dev.user_id
    assert [h["event"] for h in final["history"]] == ["raised", "acknowledge", "assign", "resolve"]


def test_host_failure_recovers_affected_tenants_only(client, signup, run, admin, platform):
    """HA-11 + release gate 'host failure': every affected workload recovers with the same endpoint;
    unaffected tenants see no change; the project shows the recovery in its history."""
    a, b = signup(), signup()
    pa, _ = a.create_project(run=run)
    pb, _ = b.create_project(run=run)
    for d, p in ((a, pa), (b, pb)):
        client.patch(f"/v1/projects/{p}", json={"idle_window_s": 10 ** 6}, headers=d.h)
    with platform.sessions() as db:
        ea = db.get(Resource, a.one(pa, "endpoint")["id"])
        eb = db.get(Resource, b.one(pb, "endpoint")["id"])
        host = ea.placement["host"]
        eb.placement = {**eb.placement, "host": "h9"}  # b runs elsewhere
        db.commit()
    host_a = a.one(pa, "endpoint")["outputs"]["host"]
    b_before = b.one(pb, "endpoint")
    client.post("/v1/platform/failures", json={"region": "us-east-1", "host": host}, headers=admin)
    run()
    after = a.one(pa, "endpoint")
    assert after["state"] == "ready" and after["outputs"]["host"] == host_a
    assert [o for o in client.get(f"/v1/projects/{pa}/operations", headers=a.h).json()["items"]
            if o["type"] == "resource.recover" and o["state"] == "succeeded"]
    assert any(al["kind"] == "recovery" for al in client.get(f"/v1/tenants/{a.tenant_id}/alerts", headers=a.h).json()["items"])
    assert b.one(pb, "endpoint")["state_changed_at"] == b_before["state_changed_at"]
    assert not [o for o in client.get(f"/v1/projects/{pb}/operations", headers=b.h).json()["items"]
                if o["type"] == "resource.recover"]


def test_offboarding_report_and_notice(client, dev, run, admin):
    """TEN-05, CX-10: offboarding revokes keys and delegations, deletes projects, and reports what is
    deleted, retained and settled; a deleted tenant cannot reappear with active credentials."""
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/tenants/{dev.tenant_id}:offboard", headers=dev.h)
    assert r.status_code == 202
    run()
    # The platform admin who can start tenant-level operations can read their outcome.
    op = client.get(f"/v1/operations/{r.json()['operation']['id']}", headers=admin).json()
    assert op["state"] == "succeeded"
    assert client.get("/v1/whoami", headers=dev.h).status_code == 401  # keys revoked
    report = op["result"]["report"]
    assert report["deleted"]["projects"] == [pid] and report["retained"]["backups"]
    assert "Still works" in report["notice"] and "Retained" in report["notice"] and "Final" in report["notice"]
    # ...but project-scoped data stays behind an operator grant.
    assert client.get(f"/v1/projects/{pid}/backups", headers=admin).status_code in (403, 404)


def test_placement_evidence_for_own_tenant_only(client, signup, run):
    """SUB-06: placement evidence matches policy; a tenant sees no other tenant's placement."""
    a, b = signup(), signup()
    pa, _ = a.create_project(run=run)
    ev = client.get(f"/v1/tenants/{a.tenant_id}/placement", headers=a.h).json()["items"]
    assert ev and all(e["matches_policy"] and e["isolation"] == "shared" for e in ev)
    assert all(not e["host_fingerprint"].startswith("h") or len(e["host_fingerprint"]) == 16 for e in ev)
    assert client.get(f"/v1/tenants/{a.tenant_id}/placement", headers=b.h).status_code == 404


def test_regulated_project_restricted_to_approved_regions_and_isolation(client, paid_tenant, run):
    """CMP-05: a tenant policy marking a project as regulated blocks non-approved regions and isolation."""
    corp = paid_tenant()
    client.patch(f"/v1/tenants/{corp.tenant_id}", json={"regulated_regions": ["us-east-1"],
                                                        "regulated_isolation": ["dedicated"]}, headers=corp.h)
    r = client.post("/v1/projects", json={"workspace_id": corp.workspace_id, "name": "phi", "regulated": True,
                                          "isolation": "shared"}, headers=corp.h)
    assert r.status_code == 422 and "regulated" in r.json()["error"]["message"]
    r = client.post("/v1/projects", json={"workspace_id": corp.workspace_id, "name": "phi", "regulated": True,
                                          "isolation": "dedicated"}, headers=corp.h)
    assert r.status_code == 202


def test_filtered_audit_export_for_own_tenant(client, signup, run):
    """CMP-06: an administrator downloads a filtered audit export for their tenant only."""
    a, b = signup(), signup()
    a.create_project(run=run)
    r = client.get(f"/v1/tenants/{a.tenant_id}/audit/export", params={"action": "project.create"}, headers=a.h)
    lines = [json.loads(x) for x in r.text.splitlines()]
    assert lines and all(x["tenant_id"] == a.tenant_id and x["action"] == "project.create" for x in lines)
    assert client.get(f"/v1/tenants/{a.tenant_id}/audit/export", headers=b.h).status_code == 404
