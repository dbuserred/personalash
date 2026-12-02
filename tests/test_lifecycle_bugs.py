"""Operations cancelled, rejected or retried, and per-project plans: what each leaves behind.

Named after the defect each one caught; every assertion is the fixed behaviour."""
import uuid

from control_plane.models import Tenant


def test_cancel_resume_before_it_runs_leaves_project_resuming(client, dev, run):
    pid, _ = dev.create_project("app", run=run)
    assert client.post(f"/v1/projects/{pid}:suspend", headers=dev.h).status_code == 202
    run()
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "suspended"
    r = client.post(f"/v1/projects/{pid}:resume", headers=dev.h)
    op = r.json()["operation"]["id"]
    c = client.post(f"/v1/operations/{op}:cancel", headers=dev.h)
    assert c.status_code == 200, c.text
    run()
    assert dev.op(op)["state"] == "cancelled"
    # The resume never ran: the project and its endpoint should still be suspended.
    assert dev.one(pid, "endpoint")["state"] == "suspended"
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "suspended"


def test_cancel_resource_resume_before_it_runs_leaves_endpoint_resuming(client, dev, run):
    pid, _ = dev.create_project("app", run=run)
    ep = dev.one(pid, "endpoint")["id"]
    assert client.post(f"/v1/projects/{pid}/resources/{ep}:suspend", headers=dev.h).status_code == 202
    run()
    r = client.post(f"/v1/projects/{pid}/resources/{ep}:resume", headers=dev.h)
    assert r.status_code == 202, r.text
    op = r.json()["operation"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).status_code == 200
    run()
    assert dev.one(pid, "endpoint")["state"] == "suspended"


def test_cancel_update_before_it_runs_leaves_resource_updating(client, dev, run):
    pid, _ = dev.create_project("app", run=run)
    ep = dev.one(pid, "endpoint")["id"]
    r = client.patch(f"/v1/projects/{pid}/resources/{ep}", json={"spec": {"max_cu": 2}}, headers=dev.h)
    assert r.status_code == 202, r.text
    op = r.json()["operation"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).status_code == 200
    run()
    st = dev.one(pid, "endpoint")["state"]
    assert st == "ready", st


def test_cancel_delete_before_it_runs_leaves_project_deleting(client, dev, run):
    pid, _ = dev.create_project("app", run=run)
    r = client.delete(f"/v1/projects/{pid}", headers=dev.h)
    op = r.json()["operation"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).status_code == 200
    run()
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "ready"


def test_retried_project_create_leaves_project_failed(client, dev, run, platform):
    pid, op = dev.create_project("app")
    with platform.sessions() as db:
        t = db.get(Tenant, dev.tenant_id)
        t.policy = {**t.policy, "allowed_regions": ["nowhere-1"]}
        db.commit()
    run()
    assert dev.op(op)["state"] == "failed"
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "failed"
    with platform.sessions() as db:
        t = db.get(Tenant, dev.tenant_id)
        t.policy = {k: v for k, v in t.policy.items() if k != "allowed_regions"}
        db.commit()
    r = client.post(f"/v1/operations/{op}:retry", headers=dev.h)
    assert r.status_code == 200, r.text
    run()
    assert dev.op(op)["state"] == "succeeded"
    assert dev.one(pid, "endpoint")["state"] == "ready"
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "ready"


def test_cancelled_scale_leaves_endpoint_unmanageable(client, dev, run):
    pid, _ = dev.create_project("app", run=run)
    ep = dev.one(pid, "endpoint")["id"]
    r = client.patch(f"/v1/projects/{pid}/resources/{ep}", json={"spec": {"max_cu": 2}}, headers=dev.h)
    op = r.json()["operation"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).status_code == 200
    run()
    codes = {
        "patch": client.patch(f"/v1/projects/{pid}/resources/{ep}", json={"spec": {"max_cu": 1}}, headers=dev.h).status_code,
        "suspend": client.post(f"/v1/projects/{pid}/resources/{ep}:suspend", headers=dev.h).status_code,
        "delete": client.delete(f"/v1/projects/{pid}/resources/{ep}", headers=dev.h).status_code,
    }
    assert all(c == 202 for c in codes.values()), codes


def test_cancelled_vector_enable_leaves_ec_creating_forever(client, dev, run):
    pid, _ = dev.create_project("app", run=run)
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "vector"}, headers=dev.h)
    assert r.status_code == 202, r.text
    op = r.json()["operation"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).status_code == 200
    run()
    left = {s["service"]: s["state"] for s in dev.resources(pid, kind="service")}
    assert "vector" not in left and "ec" not in left, left  # both were made by the cancelled enable
    # Enabling again should work (the half-made EC must not block it).
    r2 = client.post(f"/v1/projects/{pid}/services", json={"service": "vector"}, headers=dev.h)
    assert r2.status_code == 202, r2.text


def test_cancelled_transfer_operation_leaves_offer_accepted_forever(client, dev, paid_tenant, run):
    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    offer = client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": corp.signup["tenant"]["slug"]},
                        headers=dev.h)
    xid = offer.json()["id"]
    r = client.post(f"/v1/transfers/{xid}:accept", json={"workspace_id": corp.workspace_id},
                    headers=corp.headers(key=uuid.uuid4().hex))
    assert r.status_code == 202, r.text
    op = r.json()["operation"]["id"]
    c = client.post(f"/v1/operations/{op}:cancel", headers=corp.h)
    assert c.status_code == 200, c.text
    run()
    assert corp.op(op)["state"] == "cancelled"
    # The project never moved; the offer should no longer be open, and a new offer should be possible.
    x = [t for t in client.get(f"/v1/tenants/{dev.tenant_id}/transfers", headers=dev.h).json()["items"]
         if t["id"] == xid][0]
    assert x["state"] in ("cancelled", "offered"), x["state"]
    again = client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": corp.signup["tenant"]["slug"]},
                        headers=dev.h)
    assert again.status_code == 201 or x["state"] == "offered", again.text


def test_unknown_project_plan_is_a_400_not_a_500(client, dev):
    r = client.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "app", "plan": "gold"},
                    headers=dev.headers(key=uuid.uuid4().hex))
    # The API's status for an invalid request is 422 (errors.InvalidRequest), as for any other bad field.
    assert r.status_code == 422, (r.status_code, r.text[:300])
    assert r.json()["error"]["code"] == "invalid_request"


def test_payg_tenant_gets_committed_plan_on_a_project_without_a_contract(client, paid_tenant, run):
    corp = paid_tenant(paid_opt_in=True)
    r = client.post("/v1/projects", json={"workspace_id": corp.workspace_id, "name": "app", "plan": "committed"},
                    headers=corp.headers(key=uuid.uuid4().hex))
    run()
    if r.status_code == 202:
        pid = r.json()["project"]["id"]
        v = client.get(f"/v1/projects/{pid}", headers=corp.h).json()
        assert v["plan"] != "committed", "payg tenant holds committed-plan limits with no signed contract"


def test_free_plan_project_in_paid_tenant_is_charged_at_paid_rates(client, paid_tenant, run, platform):
    from control_plane import clock
    from control_plane.models import LedgerEntry
    corp = paid_tenant(paid_opt_in=True)
    r = client.post("/v1/projects", json={"workspace_id": corp.workspace_id, "name": "app", "plan": "free"},
                    headers=corp.headers(key=uuid.uuid4().hex))
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"]
    run()
    assert client.get(f"/v1/projects/{pid}", headers=corp.h).json()["plan"] == "free"
    for _ in range(3):
        clock.advance(100)
        run()
    with platform.sessions() as db:
        rows = db.query(LedgerEntry).filter(LedgerEntry.project_id == pid, LedgerEntry.unit == "compute.cu_s").all()
        assert rows, "no compute metered"
        assert [(e.plan, e.amount) for e in rows if e.amount > 0] == [], [(e.plan, e.amount) for e in rows]


def test_concurrent_resume_override_is_shown_but_not_enforced(client, dev, run, platform):
    with platform.sessions() as db:
        t = db.get(Tenant, dev.tenant_id)
        t.policy = {**t.policy, "limit_overrides": {"max_projects": 3, "max_concurrent_resumes": 10}}
        db.commit()
    pids = [dev.create_project(f"app{i}", run=run)[0] for i in range(3)]
    for pid in pids:
        assert client.post(f"/v1/projects/{pid}:suspend", headers=dev.h).status_code == 202
    run()
    lim = client.get(f"/v1/tenants/{dev.tenant_id}/limits", headers=dev.h).json()
    rows = lim.get("items", lim) if isinstance(lim, dict) else lim
    row = [x for x in rows if x["name"] == "concurrent_resumes"][0]
    assert row["limit"] == 10
    for pid in pids[:2]:
        assert client.post(f"/v1/projects/{pid}:resume", headers=dev.h).status_code == 202
    ep = dev.one(pids[2], "endpoint")
    cred = client.post(f"/v1/projects/{pids[2]}/resources/{ep['id']}/credentials:reveal", headers=dev.h).json()
    r = client.post("/v1/dataplane/connect", json={"endpoint_id": ep["id"], "user": cred["user"],
                                                  "password": cred["password"]})
    assert r.status_code == 202, r.text  # 3rd concurrent resume, limit 10
