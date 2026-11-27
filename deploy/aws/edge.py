"""The control plane's public edge on AWS staging: the load balancer's Ingress annotations, the
public address, and CloudFront's origin. deploy.sh calls it; tests/test_deploy_edge.py tests it.

Three shapes, from the deploy config Terraform writes (terraform/staging, `ingress` and `cloudfront`):

  CloudFront (the default)   people use https://<dXXXX>.cloudfront.net, or https://<public_hostname>
                             once CloudFront has a certificate for it. The load balancer accepts
                             only CloudFront: its security group admits only CloudFront's
                             origin-facing prefix list, and its one listener answers 403 unless the
                             request carries CloudFront's secret origin header (X-Origin-Verify).
                             CloudFront reaches it over HTTP, or over HTTPS when the load balancer
                             has a certificate for public_hostname.
  CloudFront, lockdown off   as before CloudFront (the escape hatch for debugging): the load
                             balancer is reachable directly as well, from `ingress.cidrs`.
  No CloudFront              the load balancer alone: HTTPS with a certificate, else plain HTTP.

The load balancer is made by the AWS Load Balancer Controller, so Terraform can't know its name
when it creates the distribution. Terraform makes the distribution with a placeholder origin and
leaves the origin alone afterwards (ignore_changes); deploy.sh points it at the writer region's
load balancer after every deploy of the writer (`origin`), which also follows a switchover.

    python3 edge.py ingress-values <config.json> <slot> <out.json>      secret: $CP_ORIGIN_SECRET
    python3 edge.py public-url     <config.json> <slot> [<lb hostname>]
    python3 edge.py origin         <config.json> <slot> <lb hostname> <in.json> <out.json>
                                   in: `aws cloudfront get-distribution-config` output; prints
                                   "changed" (out is the DistributionConfig to send) or "unchanged"
"""
from __future__ import annotations

import copy
import json
import os
import sys

ORIGIN_HEADER = "X-Origin-Verify"  # control_plane/clientip.py reads the same header
ORIGIN_ID = "alb"                   # the distribution's one origin (terraform/staging/cloudfront.tf)
SERVICE = "cp-control-plane"        # the chart's Service (release "cp")
DENY_ACTION = "not-through-cloudfront"
ANNOTATION = "alb.ingress.kubernetes.io/"


def cloudfront(c: dict) -> dict:
    cf = c.get("cloudfront") or {}
    return cf if cf.get("enabled") and cf.get("domain_name") else {}


def public_hostname(c: dict) -> str:
    return ((c.get("ingress") or {}).get("public_hostname") or "").strip().lower().rstrip(".")


def certificate(c: dict, slot: str) -> str:
    """The load balancer's ACM certificate in that region (certificates are regional)."""
    ing = c.get("ingress") or {}
    per = ing.get("certificate_arns")
    if isinstance(per, dict):
        return per.get(slot) or ""
    return ing.get("certificate_arn") or ""  # a deploy config from before per-region certificates


def locked(c: dict) -> bool:
    """Only CloudFront may reach the load balancer."""
    cf = cloudfront(c)
    return bool(cf) and cf.get("lockdown", True) is not False


def aliased(c: dict) -> bool:
    """CloudFront serves public_hostname (it has a certificate for it)."""
    host = public_hostname(c)
    return bool(host) and host in [a.lower() for a in cloudfront(c).get("aliases") or []]


def origin_https(c: dict, slot: str) -> bool:
    """CloudFront reaches this region's load balancer over HTTPS. It forwards the viewer's Host
    (public_hostname), and checks the load balancer's certificate against it, so that needs a
    load balancer certificate and CloudFront serving that name."""
    return bool(cloudfront(c)) and bool(certificate(c, slot)) and aliased(c)


def ingress_values(c: dict, slot: str, secret: str = "") -> dict:
    ing = c.get("ingress") or {}
    cert = certificate(c, slot)
    a = {
        ANNOTATION + "scheme": "internet-facing",
        ANNOTATION + "target-type": "ip",
        # Target health checks go straight to the pods: no listener rule (host or header) applies.
        ANNOTATION + "healthcheck-path": "/healthz",
        ANNOTATION + "success-codes": "200",
        # The assistant can take up to two minutes; malformed headers are dropped, not forwarded.
        ANNOTATION + "load-balancer-attributes":
            "idle_timeout.timeout_seconds=300,routing.http.drop_invalid_header_fields.enabled=true",
        ANNOTATION + "tags": f"cp-environment={c['environment']},cp-region-slot={slot}",
    }
    ingress = {"enabled": True, "className": "alb", "annotations": a}
    if locked(c):
        if not secret:
            raise SystemExit("CloudFront lockdown needs CP_ORIGIN_SECRET in the credentials secret: "
                             "run terraform apply in deploy/aws/terraform/staging")
        if any(ch in secret for ch in "*?,\"\\") or len(secret) > 128:
            raise SystemExit("the origin secret must be up to 128 letters and digits")  # ALB matches * and ?
        pl = ((cloudfront(c).get("prefix_lists") or {}).get(slot) or "").strip()
        if not pl:
            raise SystemExit(f"the deploy config has no CloudFront prefix list for {slot}: run terraform apply")
        # One listener, the protocol CloudFront uses. The prefix list counts as ~55 security group
        # rules per port, and a security group allows 60 by default: two ports wouldn't fit.
        if origin_https(c, slot):
            a[ANNOTATION + "listen-ports"] = '[{"HTTPS": 443}]'
            a[ANNOTATION + "certificate-arn"] = cert
            a[ANNOTATION + "ssl-policy"] = "ELBSecurityPolicy-TLS13-1-2-2021-06"
        else:
            a[ANNOTATION + "listen-ports"] = '[{"HTTP": 80}]'
        # Only CloudFront's addresses reach it (no inbound-cidrs: the controller then adds no
        # 0.0.0.0/0 rule) ...
        a[ANNOTATION + "security-group-prefix-lists"] = pl
        # ... and only with CloudFront's secret header: the rule forwarding to the API requires
        # it, and anything else gets the default action, a fixed 403. (A CloudFront distribution
        # of someone else's also comes from those addresses; the header is what tells ours apart.)
        a[ANNOTATION + f"conditions.{SERVICE}"] = json.dumps(
            [{"field": "http-header", "httpHeaderConfig": {"httpHeaderName": ORIGIN_HEADER, "values": [secret]}}])
        a[ANNOTATION + f"actions.{DENY_ACTION}"] = json.dumps(
            {"type": "fixed-response", "fixedResponseConfig": {
                "contentType": "text/plain", "statusCode": "403",
                "messageBody": "Use the public address (deploy/aws/deploy.sh url)."}})
        ingress["defaultAction"] = DENY_ACTION
    else:
        a[ANNOTATION + "inbound-cidrs"] = ",".join(ing.get("cidrs") or ["0.0.0.0/0"])
        if cert:
            a[ANNOTATION + "listen-ports"] = '[{"HTTP": 80}, {"HTTPS": 443}]'
            a[ANNOTATION + "certificate-arn"] = cert
            a[ANNOTATION + "ssl-policy"] = "ELBSecurityPolicy-TLS13-1-2-2021-06"
            if not cloudfront(c) or origin_https(c, slot):
                # Not when CloudFront comes in over HTTP: the redirect would send it round in a loop.
                a[ANNOTATION + "ssl-redirect"] = "443"
        else:
            a[ANNOTATION + "listen-ports"] = '[{"HTTP": 80}]'
    # No host rule: CloudFront forwards the viewer's Host (dXXXX.cloudfront.net, or the public
    # hostname), and with lockdown off people may use the load balancer's own name. The header
    # condition is the lock; a host rule would add nothing but ways to get a 403.
    return {"ingress": ingress,
            # Only the load balancer's subnets (the VPC) may vouch for a client's address.
            "config": {"CP_TRUSTED_PROXY_CIDRS": c["regions"][slot]["vpc_cidr"]}}


def public_url(c: dict, slot: str, lb_host: str = "") -> str:
    """The address people use, and CP_PUBLIC_URL (links in emails, OAuth and GitHub callbacks,
    the passkey relying party, CORS). "" before there is one."""
    host = public_hostname(c)
    cf = cloudfront(c)
    if host and aliased(c):
        return f"https://{host}"
    if host and certificate(c, slot) and not locked(c):
        return f"https://{host}"  # a CNAME straight to the load balancer
    if cf:
        return f"https://{cf['domain_name']}"
    if not lb_host:
        return ""
    return f"https://{lb_host}" if certificate(c, slot) else f"http://{lb_host}"


def origin_update(dist: dict, c: dict, slot: str, lb_host: str, secret: str) -> tuple[dict, bool]:
    """The distribution config with its origin pointed at this load balancer, and whether that
    changed anything. Only the origin is touched (Terraform owns everything else)."""
    cfg = copy.deepcopy(dist.get("DistributionConfig", dist))
    items = (cfg.get("Origins") or {}).get("Items") or []
    origin = next((o for o in items if o.get("Id") == ORIGIN_ID), None)
    if origin is None:
        raise SystemExit(f"the distribution has no origin {ORIGIN_ID!r}: was it made by terraform/staging?")
    before = json.dumps(origin, sort_keys=True)
    origin["DomainName"] = lb_host
    custom = origin.setdefault("CustomOriginConfig", {})
    custom.update({"HTTPPort": 80, "HTTPSPort": 443,
                   "OriginProtocolPolicy": "https-only" if origin_https(c, slot) else "http-only"})
    custom.setdefault("OriginSslProtocols", {"Quantity": 1, "Items": ["TLSv1.2"]})
    timeout = int(cloudfront(c).get("origin_read_timeout") or custom.get("OriginReadTimeout") or 60)
    custom["OriginReadTimeout"] = timeout
    others = [h for h in ((origin.get("CustomHeaders") or {}).get("Items") or [])
              if h.get("HeaderName", "").lower() != ORIGIN_HEADER.lower()]
    headers = others + ([{"HeaderName": ORIGIN_HEADER, "HeaderValue": secret}] if secret else [])
    origin["CustomHeaders"] = {"Quantity": len(headers), **({"Items": headers} if headers else {})}
    return cfg, json.dumps(origin, sort_keys=True) != before


def main(argv: list[str]) -> int:
    cmd, rest = argv[0], argv[1:]
    c = json.load(open(rest[0]))
    secret = os.environ.get("CP_ORIGIN_SECRET", "")  # never on a command line
    if cmd == "ingress-values":
        with open(rest[2], "w") as f:
            json.dump(ingress_values(c, rest[1], secret), f)  # JSON is YAML
    elif cmd == "public-url":
        print(public_url(c, rest[1], rest[2] if len(rest) > 2 else ""))
    elif cmd == "origin":
        # The header goes out with lockdown off too: the API trusts CloudFront's viewer address by it.
        new, changed = origin_update(json.load(open(rest[3])), c, rest[1], rest[2], secret)
        fd = os.open(rest[4], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(new, f)
        print("changed" if changed else "unchanged")
    else:
        raise SystemExit(f"unknown command {cmd}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
