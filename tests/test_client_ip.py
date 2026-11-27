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


# ---- behind CloudFront: the viewer address counts only with the secret origin header ----------------

SECRET = "s3cretOriginValue0123456789abcdefABCDEF"
EDGE = "130.176.0.5"  # a CloudFront edge server: what the ALB appends behind CloudFront


def cf_req(peer, xff=None, viewer=None, secret=None):
    headers = {}
    if xff is not None:
        headers["x-forwarded-for"] = xff
    if viewer is not None:
        headers["cloudfront-viewer-address"] = viewer
    if secret is not None:
        headers["x-origin-verify"] = secret
    return SimpleNamespace(client=SimpleNamespace(host=peer), headers=headers)


def test_through_cloudfront_the_viewer_address_is_the_client():
    r = cf_req("10.10.3.4", f"198.51.100.9, {EDGE}", "198.51.100.9:46532", SECRET)
    assert client_ip(r, VPC, SECRET) == "198.51.100.9"
    r = cf_req("10.10.3.4", EDGE, "2001:db8::7:443", SECRET)
    assert client_ip(r, VPC, SECRET) == "2001:db8::7"


def test_the_viewer_header_without_the_secret_is_ignored():
    """Anyone can send CloudFront-Viewer-Address; without our origin header it's just a header."""
    # Straight to the load balancer (lockdown off), claiming to be someone else.
    r = cf_req("10.10.3.4", "198.51.100.9", "6.6.6.6:1234")
    assert client_ip(r, VPC, SECRET) == "198.51.100.9"
    # With a wrong secret, or an empty one.
    for wrong in ("guess", "", SECRET[:-1], SECRET + "x"):
        assert client_ip(cf_req("10.10.3.4", "198.51.100.9", "6.6.6.6:1234", wrong), VPC, SECRET) == "198.51.100.9"
    # A claimed private address doesn't become one.
    assert client_ip(cf_req("10.10.3.4", "198.51.100.9", "10.10.9.9:1"), VPC, SECRET) == "198.51.100.9"


def test_without_a_configured_secret_nothing_from_cloudfront_is_trusted():
    r = cf_req("10.10.3.4", f"198.51.100.9, {EDGE}", "6.6.6.6:1234", SECRET)
    assert client_ip(r, VPC, "") == EDGE
    r = cf_req("10.10.3.4", f"198.51.100.9, {EDGE}", "6.6.6.6:1234", "")
    assert client_ip(r, VPC, "") == EDGE


def test_the_secret_counts_only_from_a_trusted_proxy():
    """Someone who learned the secret and reaches a pod directly is still themselves."""
    r = cf_req("198.51.100.66", "1.1.1.1", "6.6.6.6:1234", SECRET)
    assert client_ip(r, VPC, SECRET) == "198.51.100.66"


def test_with_the_secret_client_written_forwarded_for_is_still_ignored():
    # The viewer sent its own X-Forwarded-For and CloudFront-Viewer-Address; CloudFront replaced the
    # latter with the real one (and the secret header with ours).
    r = cf_req("10.10.3.4", f"1.1.1.1, 198.51.100.9, {EDGE}", "198.51.100.9:5000", SECRET)
    assert client_ip(r, VPC, SECRET) == "198.51.100.9"


def test_a_malformed_viewer_address_falls_back_to_the_peer():
    for bad in ("not-an-address:80", "198.51.100.9", "198.51.100.9:port", "198.51.100.9:99999", ":80"):
        assert client_ip(cf_req("10.10.3.4", f"1.1.1.1, {EDGE}", bad, SECRET), VPC, SECRET) == "10.10.3.4", bad


def test_with_the_secret_but_no_viewer_address_the_forwarded_rule_applies():
    r = cf_req("10.10.3.4", f"1.1.1.1, {EDGE}", None, SECRET)
    assert client_ip(r, VPC, SECRET) == EDGE


def test_the_rate_limiter_sees_each_viewer_behind_cloudfront(monkeypatch):
    """End to end: behind CloudFront every request reaches the ALB from an edge server; with the
    secret each viewer gets its own sign-up bucket, and a forged viewer header without it doesn't."""
    import dataclasses

    from fastapi.testclient import TestClient

    from control_plane import limits
    from control_plane.app import create_app
    from control_plane.config import Settings

    s = dataclasses.replace(Settings.from_env(), trusted_proxy_cidrs=VPC, origin_secret=SECRET)
    app = create_app(s)
    seen = []
    orig = limits.AnonymousLimiter.allow

    def spy(self, key):
        seen.append(key)
        return orig(self, key)

    monkeypatch.setattr(limits.AnonymousLimiter, "allow", spy)
    with TestClient(app, client=("10.10.3.4", 50000)) as c:
        for viewer, secret in (("198.51.100.1:1000", SECRET), ("198.51.100.2:1000", SECRET),
                               ("198.51.100.3:1000", "forged")):
            c.post("/strata/v1/signup", json={"email": "x@example.com", "password": "pw-123456789"},
                   headers={"X-Forwarded-For": f"6.6.6.6, {EDGE}", "CloudFront-Viewer-Address": viewer,
                            "X-Origin-Verify": secret})
    assert seen[:3] == ["198.51.100.1", "198.51.100.2", EDGE], seen
