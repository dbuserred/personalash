"""The address a request came from, behind a load balancer.

Behind an AWS ALB every connection comes from the load balancer's own address, inside the VPC.
Taken at face value that would put every caller in one rate-limit bucket, and make public
traffic look like it came from a private network (the private-endpoint check, `network_of`).

The load balancer appends the address it saw to `X-Forwarded-For`. That header is trusted only
when the connection itself comes from a trusted proxy (CP_TRUSTED_PROXY_CIDRS, e.g. the VPC's
CIDR). Then the header is read from the right, skipping trusted proxies, and the first other
address is the client: anything to its left was written by the client and can't be trusted.
"""
from __future__ import annotations

import ipaddress
from functools import lru_cache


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


def client_ip(request, trusted_proxies: str = "") -> str | None:
    """The client's address: the connection's peer, or, when that peer is a trusted proxy, the
    nearest address in X-Forwarded-For that isn't one."""
    peer = request.client.host if request.client else None
    nets = _networks(trusted_proxies or "")
    if not nets or peer is None or not _trusted(peer, nets):
        return peer
    hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):
        if not _trusted(hop, nets):
            try:
                return str(ipaddress.ip_address(hop))
            except ValueError:
                return peer  # a malformed entry: don't let it pick the bucket
    return peer
