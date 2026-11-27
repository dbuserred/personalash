"""Requests the platform makes to addresses tenants choose: alert webhooks, telemetry collectors,
customer key services, and identity providers.

Every one goes through `request`, which:
  * accepts only https (http too when private addresses are allowed: local development);
  * resolves the host once and refuses unless every address is public (`is_global`, and not in
    shared or deprecated ranges such as CGNAT 100.64.0.0/10 or site-local fec0::/10), and refuses
    link-local and metadata addresses even when private ones are allowed;
  * connects to the address it checked (keeping the name for TLS verification and the Host header),
    so DNS can't answer one thing to the check and another to the connection (rebinding);
  * never follows redirects, bounds the whole exchange by a deadline, and caps the response size;
  * reports failures in general terms only ("could not connect"), so the error a tenant sees can't
    be used to map the platform's network.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

# httpx logs every request's URL at INFO. Some URLs called from here are credentials (a Slack or
# Teams webhook URL is the whole secret), so its request lines never reach the logs.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)

BLOCKED = tuple(ipaddress.ip_network(n) for n in (
    "100.64.0.0/10",   # shared address space (CGNAT; often internal)
    "192.0.0.0/24", "198.18.0.0/15",
    "fec0::/10",       # deprecated site-local
    "64:ff9b::/96", "64:ff9b:1::/48",  # NAT64: an IPv4 address in disguise
    "2002::/16",       # 6to4: likewise
))
# Refused even when private addresses are allowed (CP_ALLOW_PRIVATE_WEBHOOKS): link-local, where
# the cloud's instance metadata service and EKS Pod Identity agent answer (169.254.169.254,
# 169.254.170.23, fd00:ec2::254, fd00:ec2::23), and Alibaba's metadata address. TM-INFRA-4.
NEVER = tuple(ipaddress.ip_network(n) for n in (
    "169.254.0.0/16", "fe80::/10", "fd00:ec2::/32", "100.100.100.200/32",
))


def _never(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == n.version and ip in n for n in NEVER)


class OutboundRefused(Exception):
    """The address isn't one the platform will call (scheme, resolution, or a non-public address)."""


class OutboundFailed(Exception):
    """The call was made and failed. The message is safe to show the tenant."""


@dataclass
class Response:
    status_code: int
    content: bytes
    headers: dict = field(default_factory=dict)

    def json(self):
        import json

        return json.loads(self.content or b"null")


def _private_hosts() -> frozenset[str]:
    """CP_PRIVATE_HOSTS: when private addresses are allowed (CP_ALLOW_PRIVATE_WEBHOOKS), the only
    host names that may use them, comma-separated. Empty: any host name (local development). A
    deployment open to the internet sets it, so a tenant can't aim a webhook, collector, issuer or
    key service at the cluster's own services (TM-INFRA-6)."""
    return frozenset(h.strip().lower().rstrip(".") for h in os.environ.get("CP_PRIVATE_HOSTS", "").split(",")
                     if h.strip())


def _public(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast and not any(ip in n for n in BLOCKED)


def resolve(url: str, *, allow_private: bool = False) -> tuple:
    """Check `url` and pick the address to connect to. Raises OutboundRefused with a reason."""
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        raise OutboundRefused("not a valid URL") from None
    if u.scheme not in (("https", "http") if allow_private else ("https",)) or not u.hostname:
        raise OutboundRefused("an absolute https URL is required")
    if u.username or u.password:
        raise OutboundRefused("credentials in the URL are not accepted")
    try:
        infos = socket.getaddrinfo(u.hostname, port or (443 if u.scheme == "https" else 80),
                                   type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise OutboundRefused("the host name does not resolve") from None
    ips = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise OutboundRefused("the host name does not resolve")
    if any(_never(ip) for ip in ips):
        raise OutboundRefused("the address is not public")
    if allow_private:
        named = _private_hosts()
        if named and u.hostname.lower().rstrip(".") not in named:
            allow_private = False
    if not allow_private and not all(_public(ip) for ip in ips):
        raise OutboundRefused("the address is not public")
    return u, ips[0]


def request(method: str, url: str, *, allow_private: bool = False, headers: dict | None = None,
            content: bytes | None = None, data: dict | None = None, timeout: float = 10.0,
            max_bytes: int = 1_000_000, verify=True, until=None) -> Response:
    """`verify`: certificate verification as httpx takes it (True, or an ssl.SSLContext for a
    tenant-supplied CA or, where a caller allows it explicitly, no verification). `until`: called
    with each chunk as it is read; True stops reading there (a streamed answer, such
    as an MCP server's Server-Sent Events, that has said what was needed but stays open)."""
    import httpx

    u, ip = resolve(url, allow_private=allow_private)
    host_literal = f"[{ip}]" if ip.version == 6 else str(ip)
    netloc = host_literal + (f":{u.port}" if u.port else "")
    target = urlunsplit((u.scheme, netloc, u.path or "/", u.query, ""))
    hdrs = {k: v for k, v in (headers or {}).items() if k.lower() not in ("host", "content-length",
                                                                         "transfer-encoding", "connection")}
    hdrs["Host"] = u.hostname + (f":{u.port}" if u.port else "")
    extensions = {"sni_hostname": u.hostname} if u.scheme == "https" else {}
    deadline = time.monotonic() + timeout
    try:
        with httpx.Client(timeout=httpx.Timeout(timeout), follow_redirects=False, verify=verify) as c:
            with c.stream(method, target, headers=hdrs, content=content, data=data, extensions=extensions) as r:
                body = bytearray()
                for chunk in r.iter_raw():
                    body.extend(chunk)
                    if len(body) > max_bytes:
                        raise OutboundFailed("the response was too large")
                    if time.monotonic() > deadline:
                        raise OutboundFailed("timed out")
                    if until is not None and until(chunk):
                        break
                return Response(r.status_code, bytes(body), dict(r.headers))
    except OutboundFailed:
        raise
    except httpx.TimeoutException:
        raise OutboundFailed("timed out") from None
    except httpx.ConnectError:
        raise OutboundFailed("could not connect") from None
    except httpx.HTTPError:
        raise OutboundFailed("the request failed") from None
