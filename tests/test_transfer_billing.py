"""Project transfer between tenants (PRJ-07) and self-serve to committed billing (FIN-04)."""
import uuid

import pytest

from control_plane import clock
from control_plane.models import LedgerEntry, UsageEvent
from tests.conftest import auth


def _ledger(platform, project_id=None, tenant_id=None):
    with platform.sessions() as db:
        q = db.query(LedgerEntry)
        if project_id:
            q = q.filter(LedgerEntry.project_id == project_id)
        if tenant_id:
            q = q.filter(LedgerEntry.tenant_id == tenant_id)
        return [(e.event_id, e.tenant_id, e.unit, e.quantity, e.amount, e.plan, e.occurred_at) for e in q]


def _compute(rows):
    return sum(r[3] for r in rows if r[2] == "compute.cu_s")


# ---- PRJ-07 ---------------------------------------------------------------------------------------------

def _offer_and_accept(client, src, dst, pid, run):
    offer = client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": dst.signup["tenant"]["slug"]},
                        headers=src.h)
    assert offer.status_code == 201, offer.text
    incoming = client.get(f"/v1/tenants/{dst.tenant_id}/transfers", headers=dst.h).json()["items"]
    assert [x["direction"] for x in incoming] == ["incoming"]
    r = client.post(f"/v1/transfers/{offer.json()['id']}:accept", json={"workspace_id": dst.workspace_id},
                    headers=dst.headers(key=uuid.uuid4().hex))
    assert r.status_code == 202, r.text
    run()
    op = dst.op(r.json()["operation"]["id"])
    assert op["state"] == "succeeded", op
    return offer.json()["id"], op


def test_transfer_between_tenants_moves_ownership_and_billing_at_a_recorded_time(client, dev, paid_tenant, run,
                                                                               platform):
    """PRJ-07 acceptance: ownership and billing move at a recorded time with no gap or duplication in
    usage, and the old tenant's access is revoked."""
    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=dev.h)
    ep = dev.one(pid, "endpoint")
    host = ep["outputs"]["host"]
    old_cred = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=dev.h).json()
    old_pk = client.get(f"/v1/projects/{pid}", headers=dev.h).json()["publishable_key"]
    si = client.post(f"/v1/projects/{pid}/service-identities", json={"name": "deployer"}, headers=dev.h).json()
    started = min(r[6] for r in _ledger(platform, pid)) if _ledger(platform, pid) else None
    clock.advance(600)
    run()

    xid, op = _offer_and_accept(client, dev, corp, pid, run)
    t = op["result"]["transferred_at"]
    clock.advance(600)
    run()

    rows = _ledger(platform, pid)
    before = [r for r in rows if r[1] == dev.tenant_id]
    after = [r for r in rows if r[1] == corp.tenant_id]
    assert before and after
    assert max(r[6] for r in before).isoformat() <= t <= min(r[6] for r in after).isoformat()
    # No gap and no duplicate: every metered interval appears once, and they tile the timeline.
    with platform.sessions() as db:
        intervals = sorted(tuple(float(x) for x in e.event_id.split(":")[1].split("-"))
                           for e in db.query(UsageEvent).filter(UsageEvent.resource_id == ep["id"],
                                                                UsageEvent.unit == "compute.cu_s"))
    assert len({e[0] for e in rows}) == len(rows)
    for (a0, a1), (b0, b1) in zip(intervals, intervals[1:]):
        assert abs(a1 - b0) < 1e-3, "gap or overlap in metered compute"
    assert abs(_compute(rows) - (intervals[-1][1] - intervals[0][0])) < 0.01
    assert started is None or started.timestamp() >= intervals[0][0] - 1e-3
    # Billing moved: the free tenant was never charged; the destination pays from T.
    assert all(r[4] == 0 for r in before) and sum(r[4] for r in after) > 0

    # The old tenant has lost every kind of access.
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 404
    assert client.get("/v1/projects", headers=auth(old_pk)).status_code == 401
    assert client.get(f"/v1/projects/{pid}", headers=auth(si["token"])).status_code == 401
    r = client.post("/v1/dataplane/connect", json={"endpoint_id": ep["id"], "user": old_cred["user"],
                                                  "password": old_cred["password"]})
    assert r.status_code == 401
    # The new owner has it, at the same endpoint, with new credentials.
    view = client.get(f"/v1/projects/{pid}", headers=corp.h).json()
    assert view["tenant_id"] == corp.tenant_id and view["workspace_id"] == corp.workspace_id
    ep2 = corp.one(pid, "endpoint")
    assert ep2["outputs"]["host"] == host and ep2["state"] == "ready"
    new = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=corp.h).json()
    assert new["password"] != old_cred["password"]
    assert client.post("/v1/dataplane/connect", json={"endpoint_id": ep["id"], "user": new["user"],
                                                     "password": new["password"]}).status_code == 200
    # Both tenants' audit logs record it.
    for t_, h in ((dev.tenant_id, dev.h), (corp.tenant_id, corp.h)):
        acts = [e["action"] for e in client.get(f"/v1/tenants/{t_}/audit", headers=h,
                                                params={"action": "project.transfer.completed"}).json()["items"]]
        assert acts == ["project.transfer.completed"]
    # The ledger replays to the same result.
    with platform.sessions() as db:
        platform.ledger.rebuild(db, dev.tenant_id)
        platform.ledger.rebuild(db, corp.tenant_id)
        db.commit()
    assert sorted(_ledger(platform, pid)) == sorted(rows)
    assert client.get(f"/v1/tenants/{dev.tenant_id}/transfers", headers=dev.h).json()["items"][0]["state"] == \
        "completed"


def test_transfer_needs_both_administrators_and_a_destination_that_allows_it(client, signup, paid_tenant, run):
    src, other = signup(), signup()
    corp = paid_tenant(allowed_regions=["us-west-2"], home_region="us-west-2")
    pid, _ = src.create_project(run=run)
    # Only the source's administrator offers.
    assert client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": corp.tenant_id},
                       headers=other.h).status_code == 404
    offer = client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": corp.tenant_id}, headers=src.h).json()
    assert client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": corp.tenant_id},
                       headers=src.h).status_code == 409
    # A stranger cannot accept; the source cannot accept on the destination's behalf.
    assert client.post(f"/v1/transfers/{offer['id']}:accept", json={"workspace_id": other.workspace_id},
                       headers=other.h).status_code == 404
    assert client.post(f"/v1/transfers/{offer['id']}:accept", json={"workspace_id": src.workspace_id},
                       headers=src.h).status_code in (403, 404)
    # The destination does not allow the project's region: refused, nothing moved.
    r = client.post(f"/v1/transfers/{offer['id']}:accept", json={"workspace_id": corp.workspace_id},
                    headers=corp.h)
    assert r.status_code == 403 and "region" in r.json()["error"]["message"]
    assert client.get(f"/v1/projects/{pid}", headers=src.h).json()["tenant_id"] == src.tenant_id
    # The destination declines.
    assert client.post(f"/v1/transfers/{offer['id']}:cancel", headers=corp.h).json()["state"] == "cancelled"
    # Expired offers cannot be accepted.
    offer2 = client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": corp.tenant_id}, headers=src.h).json()
    clock.advance(8 * 24 * 3600)
    r = client.post(f"/v1/transfers/{offer2['id']}:accept", json={"workspace_id": corp.workspace_id},
                    headers=corp.h)
    assert r.status_code == 409 and "expired" in r.json()["error"]["message"]


def test_accepting_twice_with_the_same_key_replays_the_transfer(client, dev, paid_tenant, run):
    """API-02 for transfers: a retried accept returns the original operation; nothing moves twice."""
    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    offer = client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": corp.tenant_id}, headers=dev.h).json()
    h = corp.headers(key="accept-once")
    first = client.post(f"/v1/transfers/{offer['id']}:accept", json={"workspace_id": corp.workspace_id}, headers=h)
    again = client.post(f"/v1/transfers/{offer['id']}:accept", json={"workspace_id": corp.workspace_id}, headers=h)
    assert first.status_code == 202 and again.status_code == 200 and again.json()["replayed"] is True
    assert again.json()["operation"]["id"] == first.json()["operation"]["id"]
    run()
    assert corp.op(first.json()["operation"]["id"])["state"] == "succeeded"
    # A different key after completion is refused: the offer is no longer open.
    late = client.post(f"/v1/transfers/{offer['id']}:accept", json={"workspace_id": corp.workspace_id},
                       headers=corp.headers(key="another"))
    assert late.status_code == 409


def test_workspace_move_still_changes_only_who_can_reach_it(client, dev, run):
    """PRJ-07: a move between workspaces keeps endpoint, keys and usage."""
    pid, _ = dev.create_project(run=run)
    ws = client.post("/v1/workspaces", json={"name": "team"}, headers=dev.h).json()
    before = client.get(f"/v1/projects/{pid}", headers=dev.h).json()
    assert client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": dev.tenant_id},
                       headers=dev.h).status_code == 422
    moved = client.post(f"/v1/projects/{pid}:transfer", json={"workspace_id": ws["id"]}, headers=dev.h).json()
    assert moved["workspace_id"] == ws["id"] and moved["publishable_key"] == before["publishable_key"]


# ---- FIN-04 ---------------------------------------------------------------------------------------------

def _card(client, dev, token="tok_visa", country="US", tax_id=None):
    return client.post(f"/v1/tenants/{dev.tenant_id}/billing/payment-method", headers=dev.h,
                       json={"token": token, "address": {"country": country}, "tax_id": tax_id})


def test_free_to_card_to_contract_keeps_usage_history_whole(away_from_month_end, client, dev, run, platform, admin):
    """FIN-04 acceptance: upgrade from free to card and from card to contract; usage history has
    no gap or duplication across both changes."""
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=dev.h)
    clock.advance(600)
    run()
    assert _card(client, dev).status_code == 200
    r = client.post(f"/v1/tenants/{dev.tenant_id}:upgrade", json={"plan": "payg", "accept_charges": True},
                    headers=dev.h)
    assert r.json()["effective_plan"] == "payg"
    clock.advance(600)
    run()
    # Card to contract needs a signed contract for this tenant.
    r = client.post(f"/v1/tenants/{dev.tenant_id}:upgrade", headers=dev.h,
                    json={"plan": "committed", "accept_charges": True, "contract_ref": "ctr_made_up"})
    assert r.status_code == 412
    contract = client.post("/v1/platform/billing/contracts", headers=admin,
                           json={"tenant_id": dev.tenant_id, "commit_amount": 1200, "term_months": 12}).json()
    r = client.post(f"/v1/tenants/{dev.tenant_id}:upgrade", headers=dev.h,
                    json={"plan": "committed", "accept_charges": True, "contract_ref": contract["ref"]})
    assert r.json()["effective_plan"] == "committed"
    clock.advance(600)
    run()

    rows = _ledger(platform, tenant_id=dev.tenant_id)
    by_plan = {}
    for r_ in rows:
        if r_[2] == "compute.cu_s":
            by_plan.setdefault(r_[5], []).append(r_)
    assert set(by_plan) == {"free", "payg", "committed"}
    assert all(r_[4] == 0 for r_ in by_plan["free"])
    for plan_, mult in (("payg", 1.0), ("committed", 0.85)):
        q, amt = sum(r_[3] for r_ in by_plan[plan_]), sum(r_[4] for r_ in by_plan[plan_])
        assert q > 500 and abs(amt - q * 0.10 / 3600 * mult) < 1e-6
    with platform.sessions() as db:
        intervals = sorted(tuple(float(x) for x in e.event_id.split(":")[1].split("-"))
                           for e in db.query(UsageEvent).filter(UsageEvent.tenant_id == dev.tenant_id,
                                                                UsageEvent.unit == "compute.cu_s"))
    for (a0, a1), (b0, b1) in zip(intervals, intervals[1:]):
        assert abs(a1 - b0) < 1e-3
    assert len({r_[0] for r_ in rows}) == len(rows)
    # A replay after both changes gives the same ledger.
    with platform.sessions() as db:
        platform.ledger.rebuild(db, dev.tenant_id)
        db.commit()
    assert sorted(_ledger(platform, tenant_id=dev.tenant_id)) == sorted(rows)
    hist = client.get(f"/v1/tenants/{dev.tenant_id}/billing", headers=dev.h).json()
    assert [h["plan"] for h in hist["plan_history"]] == ["free", "payg", "committed"]
    assert hist["account"]["payment_method"]["last4"] == "4242" and hist["account"]["contract"]["ref"] == \
        contract["ref"]
    # The invoice comes from the ledger, priced per plan, with the commitment's minimum applied.
    period = clock.now().strftime("%Y-%m")
    inv = client.post(f"/v1/tenants/{dev.tenant_id}/invoices/{period}:issue", headers=admin).json()
    assert inv["state"] == "issued" and inv["provider_ref"]
    assert {line["plan"] for line in inv["lines"] if line["service"] == "mercury"} >= {"payg", "committed"}
    assert inv["subtotal"] == 100.0  # 1200 over 12 months: the minimum exceeds metered spend
    again = client.post(f"/v1/tenants/{dev.tenant_id}/invoices/{period}:issue", headers=admin).json()
    assert again["id"] == inv["id"] and again["provider_ref"] == inv["provider_ref"]
    assert client.get(f"/v1/tenants/{dev.tenant_id}/invoices", headers=dev.h).json()["items"][0]["id"] == inv["id"]


def test_card_declines_and_fraud_screening_are_the_providers_and_repeats_are_limited(client, dev):
    r = _card(client, dev, "tok_chargeDeclined")
    assert r.status_code == 402 and r.json()["error"]["code"] == "payment_declined"
    r = _card(client, dev, "tok_riskHighest")
    assert r.status_code == 402 and "fraud" in r.json()["error"]["message"]
    _card(client, dev, "tok_chargeDeclined")
    r = _card(client, dev, "tok_visa")  # a fourth try today, even with a good card
    assert r.status_code == 402 and r.json()["error"]["details"] == {} and "too many" in r.json()["error"]["message"]
    clock.advance(86400)
    assert _card(client, dev, "tok_visa").status_code == 200
    assert _card(client, dev, "4242424242424242").status_code == 422  # never a raw card number


@pytest.mark.parametrize("country,tax_id,rate", [("GB", None, 0.20), ("DE", "DE123456789", 0.0), ("US", None, 0.0)])
def test_tax_is_computed_by_the_billing_system(client, dev, run, admin, country, tax_id, rate):
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=dev.h)
    _card(client, dev, country=country, tax_id=tax_id)
    client.post(f"/v1/tenants/{dev.tenant_id}:upgrade", json={"plan": "payg", "accept_charges": True}, headers=dev.h)
    clock.advance(36000)
    run()
    inv = client.post(f"/v1/tenants/{dev.tenant_id}/invoices/{clock.now().strftime('%Y-%m')}:issue",
                      headers=admin).json()
    assert inv["subtotal"] > 0 and inv["tax"] == round(inv["subtotal"] * rate, 2)
    assert inv["total"] == round(inv["subtotal"] + inv["tax"], 2)


def test_billing_needs_a_billing_role(client, dev, run):
    member = client.post(f"/v1/tenants/{dev.tenant_id}/members", headers=dev.h,
                         json={"email": "m@example.com", "name": "M", "role": "member"}).json()
    h = auth(member["token"])
    assert _card(client, type("D", (), {"tenant_id": dev.tenant_id, "h": h})).status_code == 403
    assert client.get(f"/v1/tenants/{dev.tenant_id}/billing", headers=h).status_code == 403
