"""Metering, admission and spend: FIN-01, FIN-02, FIN-03, FIN-05, FIN-06, SUB-03, SUB-07, CX-05, CX-09."""
from datetime import timedelta

from sqlalchemy import select

from control_plane import clock
from control_plane.metering import allowance_row, period_of
from control_plane.models import LedgerEntry, Resource, Tenant


def _connect(client, dev, pid, ep_id=None):
    ep = dev.one(pid, "endpoint") if ep_id is None else {"id": ep_id}
    creds = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=dev.h).json()
    return client.post("/v1/dataplane/connect", json={"endpoint_id": ep["id"], "user": creds["user"],
                                                      "password": creds["password"]})


def test_scale_to_zero_accrues_nothing_and_next_connection_resumes(client, dev, run, platform):
    """SUB-03, CX-08 + release gate 'scale to zero'."""
    pid, _ = dev.create_project(run=run)
    clock.advance(301)  # free idle window is 300 s
    run()
    proj = client.get(f"/v1/projects/{pid}", headers=dev.h).json()
    assert proj["state"] == "suspended" and "idle" in proj["suspension"]["reason"]
    assert proj["suspension"]["resumes_on_next_connection"] is True

    first = period_of(clock.now())

    def compute_units():
        # Every billing period the test spans: run near the end of a month, the 3 hours below
        # cross into the next one, whose usage page starts empty (it failed on 30 November).
        periods = {first, period_of(clock.now())}
        return sum(line["quantity"] for p in periods
                   for line in client.get(f"/v1/projects/{pid}/usage", params={"period": p}, headers=dev.h).json()["lines"]
                   if line["unit"] == "compute.cu_s")

    before = compute_units()
    clock.advance(3 * 3600)
    run()
    assert compute_units() == before  # a suspended project accrues zero compute Units
    r = _connect(client, dev, pid)
    assert r.status_code == 202 and r.json()["status"] == "resuming"
    run()
    assert _connect(client, dev, pid).json()["status"] == "ready"
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "ready"


def test_resume_refused_for_cap_allocates_nothing_and_says_why(client, dev, run, platform):
    """SUB-03, FIN-02, FIN-03: a resume refused for limits allocates no compute and returns a reason."""
    pid, _ = dev.create_project(run=run)
    clock.advance(301)
    run()
    with platform.sessions() as db:
        al = allowance_row(db, dev.tenant_id, "us-east-1", period_of(clock.now()))
        al.consumed_cu_s = al.granted_cu_s  # the free cap is used up
        db.commit()
    r = _connect(client, dev, pid)
    err = r.json()["error"]
    assert r.status_code == 402 and err["code"] == "admission_denied"
    assert err["scope"] == f"tenant:{dev.tenant_id}/region:us-east-1" and "Opt in to paid use" in err["next_step"]
    ep = dev.one(pid, "endpoint")
    assert ep["state"] == "suspended" and ep["capacity"]["current_cu"] == 0
    # The project page says so too, and the API's resume is refused the same way (CX-05 dry run first).
    dry = client.post(f"/v1/projects/{pid}:resume?dry_run=true", headers=dev.h).json()
    assert dry["admission"]["allowed"] is False and dry["estimate"]["label"] == "estimate"
    assert client.post(f"/v1/projects/{pid}:resume", headers=dev.h).status_code == 402


def test_reaching_free_cap_stops_chargeable_work_but_export_still_works(client, dev, run, platform):
    """FIN-03: reaching the cap stops new chargeable work; the developer can still export; nothing is charged."""
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=dev.h)
    with platform.sessions() as db:
        al = allowance_row(db, dev.tenant_id, "us-east-1", period_of(clock.now()))
        al.consumed_cu_s = al.granted_cu_s - 100  # 100 CU-s left
        db.commit()
    clock.advance(1000)  # the running endpoint uses it up
    run()
    ep = dev.one(pid, "endpoint")
    assert ep["state"] == "suspended" and ep["state_reason"].startswith("cap reached")
    proj = client.get(f"/v1/projects/{pid}", headers=dev.h).json()
    assert proj["suspension"]["resumes_on_next_connection"] is False and "export" in proj["suspension"]["next_step"].lower()
    br = dev.one(pid, "branch")
    b = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=dev.h)
    assert b.status_code == 202
    run()
    bid = b.json()["backup"]["id"]
    assert client.get(f"/v1/projects/{pid}/backups/{bid}/download", headers=dev.h).status_code == 200
    usage = client.get(f"/v1/tenants/{dev.tenant_id}/usage", headers=dev.h).json()
    assert usage["total"] == 0.0 and any(line["quantity"] > 0 for line in usage["lines"])  # recorded, never charged
    alerts = client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()["items"]
    assert {a["severity"] for a in alerts if a["kind"] == "cap"} == {"warning", "critical"}  # CX-09


def test_cap_usage_visible_before_reaching_it(client, dev, run):
    """CX-09: usage against every cap is visible."""
    dev.create_project(run=run)
    clock.advance(120)
    run()
    rows = client.get(f"/v1/tenants/{dev.tenant_id}/limits", headers=dev.h).json()["items"]
    cap = next(r for r in rows if r["name"] == "compute_cu_s")
    assert cap["hard_cap"] and cap["limit"] == 50 * 3600 and cap["used"] > 0
    # used and reserved are each rounded to 3 places; headroom is rounded once from the exact values,
    # so re-deriving it from the rounded parts can be 0.001 off.
    assert abs(cap["headroom"] - (cap["limit"] - cap["used"] - cap["reserved"])) <= 0.002
    assert {r["name"] for r in rows} >= {"projects", "workspaces", "concurrent_operations", "concurrent_resumes",
                                        "read_requests", "change_requests"}


def test_tenant_cap_holds_across_two_regions_under_partition(client, signup, run, platform, settings):
    """FIN-02: the cap is divided among regions in advance; concurrent admissions in two regions
    (no cross-region call at all) cannot exceed it."""
    dev = signup()
    client.patch(f"/v1/tenants/{dev.tenant_id}", json={"allowed_regions": ["us-east-1", "us-west-2"]}, headers=dev.h)
    with platform.sessions() as db:
        t = db.get(Tenant, dev.tenant_id)
        from control_plane.metering import issue_allowances

        rows = issue_allowances(db, t, settings)
        granted = {r.region: r.granted_cu_s for r in rows}
        assert sum(granted.values()) == 50 * 3600 and granted["us-east-1"] > granted["us-west-2"]
        db.commit()
    # Each region admits from its own share only; both race until refused.
    admitted = {"us-east-1": 0.0, "us-west-2": 0.0}
    from control_plane import errors
    from control_plane.models import Project

    for region in ("us-east-1", "us-west-2"):
        with platform.sessions() as db:
            t = db.get(Tenant, dev.tenant_id)
            proj = Project(tenant_id=t.id, region=region)
            while True:
                try:
                    platform.admission.check(db, tenant=t, project=proj, region=region, need_cu_s=3600, what="agent-run")
                except errors.AdmissionDenied:
                    break
                allowance_row(db, t.id, region, period_of(clock.now())).reserved_cu_s += 3600
                admitted[region] += 3600
            db.commit()
    assert sum(admitted.values()) <= 50 * 3600


def test_usage_ledger_once_per_event_replay_and_late_events(client, dev, run, platform):
    """FIN-01: every event carries its scope; recorded once; zero-charge recorded; replay rebuilds the same
    ledger; skewed timestamps flagged; late events after finalisation become labelled adjustments."""
    pid, _ = dev.create_project(run=run)
    clock.advance(200)
    run()
    led = platform.ledger
    now = clock.now()
    with platform.sessions() as db:
        kw = dict(tenant_id=dev.tenant_id, project_id=pid, workspace_id=dev.workspace_id, service="data_api",
                  unit="data_api.requests", region="us-east-1", isolation="shared")
        assert led.record(db, event_id="evt-1", quantity=1000, occurred_at=now, **kw) is True
        assert led.record(db, event_id="evt-1", quantity=1000, occurred_at=now, **kw) is False  # duplicate delivery
        led.record(db, event_id="evt-skew", quantity=5, occurred_at=now + timedelta(minutes=10), **kw)
        last_month = (now.replace(day=1) - timedelta(days=1)).replace(hour=12)
        led.finalize(db, dev.tenant_id, period_of(last_month))
        led.record(db, event_id="evt-late", quantity=7, occurred_at=last_month, **kw)
        db.commit()
        entries = {e.event_id: e for e in db.scalars(select(LedgerEntry).where(LedgerEntry.tenant_id == dev.tenant_id))}
        e1 = entries["evt-1"]
        assert (e1.tenant_id, e1.workspace_id, e1.project_id, e1.service, e1.unit, e1.region, e1.isolation) == \
            (dev.tenant_id, dev.workspace_id, pid, "data_api", "data_api.requests", "us-east-1", "shared")
        assert e1.amount == 0.0 and e1.price_version  # free: recorded, zero charge, rated at a price version
        assert entries["evt-skew"].skew_flagged and not e1.skew_flagged
        late = entries["evt-late"]
        assert late.adjustment and late.adjustment_label == f"late usage from {period_of(last_month)}"
        assert late.period == period_of(now) and late.usage_period == period_of(last_month)
        snapshot = sorted((e.event_id, e.quantity, e.amount, e.period, e.adjustment) for e in entries.values())
        n = led.rebuild(db, dev.tenant_id)
        db.commit()
        rebuilt = sorted((e.event_id, e.quantity, e.amount, e.period, e.adjustment)
                         for e in db.scalars(select(LedgerEntry).where(LedgerEntry.tenant_id == dev.tenant_id)))
        assert rebuilt == snapshot and n == len(snapshot)


def test_estimate_before_and_reconciled_actual_after(client, paid_tenant, run):
    """FIN-05, CX-05: an estimate before the chargeable action, and the reconciled actual for the same operation."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch")
    body = {"service": "mercury", "kind": "endpoint", "name": "big", "parent_id": br["id"], "spec": {"min_cu": 2, "max_cu": 4}}
    dry = client.post(f"/v1/projects/{pid}/resources?dry_run=true", json=body, headers=corp.h).json()
    assert dry["estimate"]["label"] == "estimate" and dry["estimate"]["units"]["compute.cu_s"] == 2 * 3600
    assert dry["estimate"]["amount"] > 0 and dry["admission"] == {"allowed": True}
    assert len(corp.resources(pid, kind="endpoint")) == 1  # dry run created nothing
    r = client.post(f"/v1/projects/{pid}/resources", json=body, headers=corp.h)
    op_id = r.json()["operation"]["id"]
    run()
    clock.advance(600)
    run()
    op = corp.op(op_id)
    assert op["estimate"]["amount"] == dry["estimate"]["amount"]
    assert op["actual"]["units"]["compute.cu_s"] > 0 and op["actual"]["amount"] > 0 and op["actual"]["reconciled"]


def test_blocking_budget_stops_new_chargeable_work(client, paid_tenant, run):
    """FIN-06: a budget set to block stops new chargeable work at the threshold."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    client.post(f"/v1/tenants/{corp.tenant_id}/budgets", json={"amount": 0.05, "block": True}, headers=corp.h)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=corp.h)
    clock.advance(1800)  # 1 CU for 30 min = $0.05 at $0.10/CU-hour
    run()
    br = corp.one(pid, "branch")
    r = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "mercury", "kind": "endpoint", "name": "more", "parent_id": br["id"], "spec": {"max_cu": 1}})
    assert r.status_code == 402 and r.json()["error"]["code"] == "admission_denied"
    alerts = client.get(f"/v1/tenants/{corp.tenant_id}/alerts", headers=corp.h).json()["items"]
    assert any(a["kind"] == "budget" for a in alerts)


def test_paid_use_needs_explicit_opt_in(client, dev, run, platform):
    """FIN-03, FIN-04: a developer must opt in explicitly; upgrade keeps usage history."""
    from control_plane.models import LedgerEntry

    dev.create_project(run=run)
    clock.advance(60)
    run()
    with platform.sessions() as db:
        before = {(e.event_id, e.quantity, e.amount, e.plan) for e in
                  db.query(LedgerEntry).filter(LedgerEntry.tenant_id == dev.tenant_id)}
    r = client.post(f"/v1/tenants/{dev.tenant_id}:upgrade", json={"plan": "payg"}, headers=dev.h)
    assert r.status_code == 422 and "accept_charges" in r.json()["error"]["next_step"]
    r = client.post(f"/v1/tenants/{dev.tenant_id}:upgrade", json={"plan": "payg", "accept_charges": True}, headers=dev.h)
    assert r.status_code == 412 and "payment-method" in r.json()["error"]["next_step"]
    r = client.post(f"/v1/tenants/{dev.tenant_id}/billing/payment-method", headers=dev.h,
                    json={"token": "tok_visa", "address": {"country": "US"}})
    assert r.status_code == 200, r.text
    r = client.post(f"/v1/tenants/{dev.tenant_id}:upgrade", json={"plan": "payg", "accept_charges": True}, headers=dev.h)
    assert r.json()["effective_plan"] == "payg"
    with platform.sessions() as db:
        after = {(e.event_id, e.quantity, e.amount, e.plan) for e in
                 db.query(LedgerEntry).filter(LedgerEntry.tenant_id == dev.tenant_id)}
    assert before <= after  # every earlier entry is unchanged, still rated on the free plan


def test_capacity_exhaustion_fails_cleanly_and_keeps_recovery_reserve(client, paid_tenant, run, platform, admin):
    """SUB-07 + release gate 'capacity pressure': new creates fail with guidance and allocate nothing,
    while recovery still completes from the reserve."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=corp.h)
    br = corp.one(pid, "branch")
    platform.capacity.total = 20.0
    platform.capacity.reserve = 4.0
    platform.capacity.hosts = 2
    big = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "mercury", "kind": "endpoint", "name": "fill", "parent_id": br["id"],
        "spec": {"min_cu": 8, "max_cu": 8}})
    assert big.status_code == 202
    run()
    more = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "mercury", "kind": "endpoint", "name": "more", "parent_id": br["id"],
        "spec": {"min_cu": 8, "max_cu": 8}})
    run()
    op = corp.op(more.json()["operation"]["id"])
    assert op["state"] == "failed" and op["failure"]["class"] == "capacity" and op["failure"]["next_step"]
    failed = client.get(f"/v1/projects/{pid}/resources/{more.json()['resource']['id']}", headers=corp.h).json()
    assert failed["capacity"]["current_cu"] == 0  # allocated nothing
    # Recovery still completes: lose the host running the big endpoint.
    with platform.sessions() as db:
        host = db.get(Resource, big.json()["resource"]["id"]).placement["host"]
    client.post("/v1/platform/failures", json={"region": "us-east-1", "host": host}, headers=admin)
    run()
    rec = client.get(f"/v1/projects/{pid}/resources/{big.json()['resource']['id']}", headers=corp.h).json()
    assert rec["state"] == "ready"
