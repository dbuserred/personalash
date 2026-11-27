"""The address a request came from, behind a load balancer (and CloudFront).

Behind an AWS ALB every connection comes from the load balancer's own address, inside the VPC.
Taken at face value that would put every caller in one rate-limit bucket, and make public
traffic look like it came from a private network (the private-endpoint check, `network_of`).

The load balancer appends the address it saw to `X-Forwarded-For`. That header is trusted only
when the connection itself comes from a trusted proxy (CP_TRUSTED_PROXY_CIDRS, e.g. the VPC's
CIDR). Then the header is read from the right, skipping trusted proxies, and the first other
address is the client: anything to its left was written by the client and can't be trusted.

Behind CloudFront the address the load balancer saw is a CloudFront edge server's, so that rule
alone would put everyone behind one edge in one bucket. CloudFront sends the viewer's own address
in `CloudFront-Viewer-Address` (address:port; CloudFront sets it, replacing any the viewer sent).
It is believed only when the request also carries our distribution's secret origin header
(X-Origin-Verify = CP_ORIGIN_SECRET, which CloudFront adds and nobody else knows) and the
connection comes from a trusted proxy. Without both, the header is ignored like any other a client
can write, and X-Forwarded-For is read as above.
"""
from __future__ import annotations

import hmac
import ipaddress
from functools import lru_cache

ORIGIN_HEADER = "x-origin-verify"  # deploy/aws/edge.py sets the same on CloudFront's origin
VIEWER_HEADER = "cloudfront-viewer-address"


@lru_cache(maxsize=32)
def _networks(spec: str) -> tuple:
    out = []
    for part in spec.split(","):
        part = part.strip()
        if part:
            out.append(ipaddress.ip_network(part, strict=False))
    return tuple(out)


def _trusted(addr: str, nets: tuple) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip in n for n in nets)


def from_cloudfront(request, origin_secret: str) -> bool:
    """The request carries our distribution's secret origin header."""
    if not origin_secret:
        return False
    given = request.headers.get(ORIGIN_HEADER)
    return given is not None and hmac.compare_digest(given.encode(), origin_secret.encode())


def _viewer(value: str | None) -> str | None:
    """CloudFront-Viewer-Address: "198.51.100.10:46532" or "2001:db8::1:46532" (the port last)."""
    if not value:
        return None
    value = value.strip()
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdigit() or not 0 <= int(port) <= 65535:
        return None
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return None


def client_ip(request, trusted_proxies: str = "", origin_secret: str = "") -> str | None:
    """The client's address: the connection's peer, or, when that peer is a trusted proxy,
    CloudFront's viewer address (with our secret origin header) or the nearest address in
    X-Forwarded-For that isn't a trusted proxy."""
    peer = request.client.host if request.client else None
    nets = _networks(trusted_proxies or "")
    if not nets or peer is None or not _trusted(peer, nets):
        return peer
    if from_cloudfront(request, origin_secret):
        value = request.headers.get(VIEWER_HEADER)
        if value:
            # Set by CloudFront itself; a malformed one doesn't get to pick the bucket.
            return _viewer(value) or peer
        # No viewer address (the origin request policy doesn't send it): fall through to
        # X-Forwarded-For, whose right-most outside entry is then the CloudFront edge.
    hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):
        if not _trusted(hop, nets):
            try:
                return str(ipaddress.ip_address(hop))
            except ValueError:
                return peer  # a malformed entry: don't let it pick the bucket
    return peer
