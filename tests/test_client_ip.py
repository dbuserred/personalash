"""The client's address behind a load balancer: X-Forwarded-For counts only from a trusted proxy,
read from the right, so a client can't choose its own rate-limit bucket or pass for a private
network."""
from types import SimpleNamespace

from control_plane.clientip import client_ip

VPC = "10.10.0.0/16"


def req(peer, xff=None):
    headers = {"x-forwarded-for": xff} if xff is not None else {}
    return SimpleNamespace(client=SimpleNamespace(host=peer) if peer else None, headers=headers)


def test_without_trusted_proxies_the_peer_is_the_client():
    assert client_ip(req("203.0.113.7", "1.2.3.4")) == "203.0.113.7"


def test_behind_the_load_balancer_the_forwarded_address_is_the_client():
    assert client_ip(req("10.10.3.4", "198.51.100.9"), VPC) == "198.51.100.9"


def test_a_client_cant_pick_its_address_by_sending_the_header_itself():
    # The client sent "X-Forwarded-For: 1.1.1.1"; the ALB appended the address it really saw.
    assert client_ip(req("10.10.3.4", "1.1.1.1, 198.51.100.9"), VPC) == "198.51.100.9"
    # A client claiming a private address doesn't become one.
    assert client_ip(req("10.10.3.4", "10.10.9.9, 198.51.100.9"), VPC) == "198.51.100.9"


def test_a_direct_caller_cant_use_the_header():
    """Someone reaching a pod directly (not through a trusted proxy) is themselves."""
    assert client_ip(req("198.51.100.9", "10.10.0.1"), VPC) == "198.51.100.9"


def test_several_trusted_hops_are_skipped():
    assert client_ip(req("10.10.3.4", "198.51.100.9, 10.10.7.7"), VPC) == "198.51.100.9"


def test_malformed_or_missing_headers_fall_back_to_the_peer():
    assert client_ip(req("10.10.3.4", "not-an-address"), VPC) == "10.10.3.4"
    assert client_ip(req("10.10.3.4"), VPC) == "10.10.3.4"
    assert client_ip(req("10.10.3.4", "10.10.1.1"), VPC) == "10.10.3.4"
    assert client_ip(req(None, "1.2.3.4"), VPC) is None


def test_the_rate_limiter_sees_each_client_behind_the_load_balancer(monkeypatch):
    """End to end: with the VPC trusted, two clients behind the same ALB address get separate
    sign-up buckets, and one that sends its own X-Forwarded-For still lands in its own."""
    from fastapi.testclient import TestClient

    from control_plane.app import create_app
    from control_plane.config import Settings

    import dataclasses

    s = dataclasses.replace(Settings.from_env(), trusted_proxy_cidrs=VPC)
    app = create_app(s)
    seen = []
    from control_plane import limits

    orig = limits.AnonymousLimiter.allow

    def spy(self, key):
        seen.append(key)
        return orig(self, key)

    monkeypatch.setattr(limits.AnonymousLimiter, "allow", spy)
    with TestClient(app, client=("10.10.3.4", 50000)) as c:
        for who in ("198.51.100.1", "198.51.100.2", "6.6.6.6, 198.51.100.3"):
            c.post("/strata/v1/signup", json={"email": "x@example.com", "password": "pw-123456789"},
                   headers={"X-Forwarded-For": who})
    assert seen[:3] == ["198.51.100.1", "198.51.100.2", "198.51.100.3"], seen
