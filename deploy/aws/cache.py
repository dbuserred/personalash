"""Strata Cache's deploy-time pieces (deploy.sh strata_cache; deploy/aws/README.md, "Strata Cache";
the objects themselves are in k8s/cache.yaml).

    CACHE_ADMIN_PASSWORD=... CACHE_PROXY_PASSWORD=... CACHE_EXPORTER_PASSWORD=... \\
        python3 cache.py conf <maxmemory>                  -> valkey.conf (users by SHA-256 only)
    python3 cache.py service <rehearsal|staging> [cidrs]   -> the TLS proxy's Service (JSON)
    python3 cache.py host <service.json>                   -> the proxy's load balancer name ("" until made)

The platform's three ACL users are in the config file, by the SHA-256 of their passwords (the
passwords come from the environment, never argv, and are not in the output): `cp-admin` (the
control plane), `cp-proxy` (the TLS proxy: reads `_cp:proxy:*`, counts in `_cp:ops:*`) and
`cp-exporter` (metrics: INFO and the like, no keys). The default user is off. Each project's user is
made at run time by the control plane (ACL SETUSER) and isn't saved: after a restart the controller's
cache pass makes them again from the store. Their rules (and these three) come from
control_plane/strata/cache/acl.py, loaded here by path so this script needs nothing installed.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

ACL_PY = Path(__file__).resolve().parents[2] / "control_plane" / "strata" / "cache" / "acl.py"
PROXY_PORT = 6380
NLB_ANNOTATIONS = {
    "service.beta.kubernetes.io/aws-load-balancer-type": "external",
    "service.beta.kubernetes.io/aws-load-balancer-nlb-target-type": "ip",
    "service.beta.kubernetes.io/aws-load-balancer-scheme": "internet-facing",
    # The proxy applies each project's allow-list to the client's own address.
    "service.beta.kubernetes.io/aws-load-balancer-target-group-attributes": "preserve_client_ip.enabled=true",
    "service.beta.kubernetes.io/aws-load-balancer-attributes": "load_balancing.cross_zone.enabled=true",
}


def _acl():
    spec = importlib.util.spec_from_file_location("strata_cache_acl", ACL_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _hash(var: str) -> str:
    pw = os.environ.get(var, "")
    if len(pw) < 24:
        raise SystemExit(f"{var} must be set (24 characters or more)")
    return hashlib.sha256(pw.encode()).hexdigest()


def conf(maxmemory: str) -> str:
    if not re.fullmatch(r"[0-9]+(kb|mb|gb)", maxmemory):
        raise SystemExit("maxmemory is like 1gb or 256mb")
    acl = _acl()
    admin = ["reset", "on", "#" + _hash("CACHE_ADMIN_PASSWORD"), "~*", "&*", "+@all"]
    lines = [
        "# Strata Cache (deploy/aws/cache.py). Made by deploy.sh; holds no password, only hashes.",
        "port 6379",
        "bind * -::*",
        "databases 1",                     # SELECT/MOVE/SWAPDB/COPY DB reach nothing the meter can't see
        "dir /data",
        "appendonly yes",                  # the append-only file on the volume: at most a second lost
        "appendfsync everysec",
        'save ""',
        f"maxmemory {maxmemory}",
        "maxmemory-policy noeviction",     # full: writes refused, never another project's keys evicted
        "maxclients 4000",
        "timeout 0",
        "tcp-keepalive 60",
        "proto-max-bulk-len 8mb",          # the largest plan's request
        "client-query-buffer-limit 16mb",
        "client-output-buffer-limit pubsub 32mb 8mb 60",
        "lazyfree-lazy-user-del yes",      # deleting a project's keys never stalls the others
        "enable-debug-command no",
        "enable-module-command no",
        "enable-protected-configs no",
        "user default reset off",
        "user " + acl.ADMIN_USER + " " + " ".join(admin),
        "user " + acl.PROXY_USER + " " + " ".join(acl.proxy_rule(_hash("CACHE_PROXY_PASSWORD"))),
        "user " + acl.EXPORTER_USER + " " + " ".join(acl.exporter_rule(_hash("CACHE_EXPORTER_PASSWORD"))),
    ]
    return "\n".join(lines) + "\n"


def service(mode: str, cidrs: list[str]) -> dict:
    if mode not in ("rehearsal", "staging"):
        raise SystemExit("mode is rehearsal or staging")
    svc = {"apiVersion": "v1", "kind": "Service",
           "metadata": {"name": "cache-proxy", "namespace": "cp-cache",
                        "labels": {"app.kubernetes.io/name": "cache-proxy", "app.kubernetes.io/part-of": "strata-cache"}},
           "spec": {"type": "ClusterIP", "selector": {"app.kubernetes.io/name": "cache-proxy"},
                    "ports": [{"name": "rediss", "port": PROXY_PORT, "targetPort": PROXY_PORT, "protocol": "TCP"}]}}
    if mode == "staging":
        # A Network Load Balancer: TCP passthrough (the proxy terminates TLS), the client's address kept.
        svc["metadata"]["annotations"] = dict(NLB_ANNOTATIONS)
        svc["spec"]["type"] = "LoadBalancer"
        if cidrs and cidrs != ["0.0.0.0/0"]:
            svc["spec"]["loadBalancerSourceRanges"] = cidrs
    return svc


def host(path: str) -> str:
    try:
        s = json.loads(Path(path).read_text() or "{}")
    except ValueError:
        return ""
    for ing in ((s.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []:
        if ing.get("hostname"):
            return ing["hostname"]
    return ""


def main(argv: list[str]) -> None:
    if len(argv) == 2 and argv[0] == "conf":
        sys.stdout.write(conf(argv[1]))
    elif len(argv) in (2, 3) and argv[0] == "service":
        cidrs = [c for c in (argv[2] if len(argv) == 3 else "").split(",") if c]
        json.dump(service(argv[1], cidrs), sys.stdout)
    elif len(argv) == 2 and argv[0] == "host":
        print(host(argv[1]))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
