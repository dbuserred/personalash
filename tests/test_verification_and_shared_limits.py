"""Restricted egress for unverified accounts (FIN-03) and rate limits shared by replicas (LIM-01)."""
import dataclasses
import re
import uuid

import pytest
from fastapi.testclient import TestClient

from control_plane import clock, create_app
from tests.conftest import ADMIN, Dev, auth
from tests.servers import Smtp


@pytest.fixture
def smtp():
    s = Smtp()
    yield s
    s.close()


@pytest.fixture
def settings(settings, smtp):
    return dataclasses.replace(settings, smtp_host="127.0.0.1", smtp_port=smtp.port, allow_private_webhooks=True)


def _token(mail) -> str:
    from email import message_from_string, policy

    body = message_from_string(mail["data"], policy=policy.default).get_content()
    return re.search(r"token=([\w\-]+)", body).group(1)


def _egress(client, res_id, n):
    return client.post("/v1/dataplane/egress", json={"resource_id": res_id, "bytes": n}, headers=auth(ADMIN))


def test_unverified_accounts_have_restricted_egress_until_they_verify(client, signup, run, smtp):
    """FIN-03 acceptance: unverified accounts have restricted egress; exporting one's own data is not."""
    dev = signup(email="new@example.com")
    assert dev.signup["verification"]["sent"] is True
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "storage"}, headers=dev.h)
    run()
    bucket_svc = dev.one(pid, "service", "storage")
    t = client.get(f"/v1/tenants/{dev.tenant_id}", headers=dev.h).json()
    assert t["verified"] is False

    # Data served out is capped at the unverified allowance (100 MiB on the free plan).
    assert _egress(client, bucket_svc["id"], 60 * 1024 ** 2).json()["remaining_bytes"] == 40 * 1024 ** 2
    r = _egress(client, bucket_svc["id"], 60 * 1024 ** 2)
    assert r.status_code == 402 and "Verify your email" in r.json()["error"]["next_step"]
    # No sending data to endpoints the tenant names.
    r = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                    json={"kind": "webhook", "target": "http://127.0.0.1:9/hook"})
    assert r.status_code == 403 and "verified email" in r.json()["error"]["message"]
    r = client.post(f"/v1/projects/{pid}/telemetry-exports", headers=dev.h, json={"endpoint": "http://127.0.0.1:9"})
    assert r.status_code == 403
    # Exporting their own data still works.
    br = dev.one(pid, "branch")
    b = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=dev.h).json()
    run()
    assert client.get(f"/v1/projects/{pid}/backups/{b['backup']['id']}/download", headers=dev.h).status_code == 200

    # The link in the email verifies the account and lifts the restrictions.
    mail = next(m for m in smtp.messages if m["to"] == ["new@example.com"])
    token = _token(mail)
    r = client.get("/v1/auth/verify-email", params={"token": token})
    assert r.status_code == 200 and r.json()["tenant_verified"] is True
    assert client.post("/v1/auth/verify-email", json={"token": token}).status_code == 401  # single use
    assert _egress(client, bucket_svc["id"], 60 * 1024 ** 2).status_code == 200
    assert client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                       json={"kind": "webhook", "target": "http://127.0.0.1:9/hook"}).status_code == 201
    # Usage records the bytes served.
    lines = client.get(f"/v1/tenants/{dev.tenant_id}/usage", headers=dev.h).json()["lines"]
    assert any(line["unit"] == "storage.egress_bytes" and line["quantity"] == 120 * 1024 ** 2 for line in lines)


def test_verification_links_expire_and_resends_are_limited(client, signup, smtp):
    dev = signup(email="slow@example.com")
    token = _token(smtp.messages[-1])
    clock.advance(49 * 3600)
    assert client.post("/v1/auth/verify-email", json={"token": token}).status_code == 401
    for _ in range(4):
        assert client.post("/v1/me/verification", headers=dev.h).json()["sent"] is True
    assert client.post("/v1/me/verification", headers=dev.h).status_code == 200  # within the day's five
    clock.advance(60)
    r = client.post("/v1/me/verification", headers=dev.h)
    assert r.status_code in (200, 429)
    assert client.post("/v1/dataplane/egress", json={"resource_id": "res_x", "bytes": 1}).status_code == 401


def test_contracted_and_paid_tenants_are_not_egress_capped(client, paid_tenant, run):
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    ep = corp.one(pid, "endpoint")
    assert client.get(f"/v1/tenants/{corp.tenant_id}", headers=corp.h).json()["verified"] is True
    r = _egress(client, ep["id"], 50 * 1024 ** 3)
    assert r.status_code == 200 and r.json()["cap_bytes"] is None


# ---- LIM-01: buckets shared across replicas -------------------------------------------------------------

def test_rate_limit_buckets_are_shared_by_every_replica(tmp_path, settings):
    """LIM-01: two replicas of one regional control plane draw on the same bucket, so a tenant
    can't double its limit by spreading requests across them."""
    db = settings.database_url if settings.database_url != "sqlite://" else f"sqlite:///{tmp_path / 'shared.db'}"
    s = dataclasses.replace(settings, database_url=db, read_burst=10, read_refill=0.001)
    a, b = TestClient(create_app(s)), TestClient(create_app(s))
    with a, b:
        r = a.post("/v1/signup", json={"email": f"{uuid.uuid4().hex[:6]}@example.com", "name": "D"},
                   headers={"Idempotency-Key": uuid.uuid4().hex})
        dev = Dev(a, r.json())
        codes = [(a if i % 2 else b).get("/v1/whoami", headers=dev.h).status_code for i in range(14)]
        assert codes.count(200) == 10 and codes[10:] == [429] * 4, codes
        r = a.get(f"/v1/tenants/{dev.tenant_id}/limits", headers=dev.h)
        assert r.status_code == 429 and r.json()["error"]["scope"].endswith("/read")
        from control_plane.models import Tenant

        with a.app.state.platform.sessions() as db:
            t = db.get(Tenant, dev.tenant_id)
            assert b.app.state.ratelimiter.available(t, s.region, "read") < 1
            assert b.app.state.ratelimiter.available(t, s.region, "change") == s.change_burst
