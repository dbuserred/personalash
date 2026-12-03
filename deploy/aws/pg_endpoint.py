"""The public Postgres endpoint's Kubernetes objects (deploy.sh pg-endpoint; docs/strata.md, "Connect
with a Postgres client"; deploy/aws/README.md, "Postgres endpoint").

    python3 pg_endpoint.py manifests <rehearsal|staging> <current-hba.json|-> [source-cidrs] [read on|off]  -> JSON list
    python3 pg_endpoint.py host <service.json>                                             -> the NLB's name
    python3 pg_endpoint.py poolers <on|off>       -> the Poolers the controller patches (comma-separated)

Two CloudNativePG Poolers on the `engine` cluster: `engine-pooler-tx` (transaction mode) and
`engine-pooler-session` (session mode). Their authentication is Strata's own: auth_query
`SELECT usename, passwd FROM _cp_pooler.lookup($1)` as `cp_pooler_auth` (the control plane creates
the role and the function; its password is in the `engine-pooler-auth` basic-auth secret), and the
pg_hba rules the controller writes (strata/pipelines/pooler.py). A new Pooler starts closed (TLS
only, then reject everything); an existing one keeps the rules it has, so a deploy never reopens or
wipes a project's allow-list. TLS is required of clients (pg_hba rejects every hostnossl connection) and served
with the cluster's certificate.

On AWS each Pooler's Service is a Network Load Balancer (the AWS Load Balancer Controller): TCP
passthrough, IP targets, client IP preservation on (PgBouncer must see the client's address to
apply the allow-list; terminating TLS on the load balancer would hide it), internet-facing. On kind
(rehearsal) the Services stay ClusterIP: there is no load balancer there.

The read pooler (opt-in: deploy.sh's CP_PG_READ_POOLER, off by default): a third Pooler,
`engine-pooler-read`, of `type: ro`, so PgBouncer's server connections go to the engine's `-ro`
Service, the hot standbys in this region, never the primary. Transaction mode, and otherwise the
same as the other two: the same PgBouncer image (pinned by digest), pod hardening, instances, parameters,
auth_query and secret, the same TLS, the same pg_hba (the controller writes the same rules into
every Pooler it is given), its own NLB Service with the same annotations, and the same
`strata.dev/pg-endpoint` label (so the engine-pooler NetworkPolicy covers it, and the engine's
policy admits it by its cnpg.io/poolerName label). `ro`, not `r` (any instance): a read string that
could land on the primary would accept writes some of the time, and a client couldn't tell which;
with `ro` a write always fails the same way, and the primary's connections stay for writers. The
price: with no healthy replica, the read string has nowhere to go (connections fail) while the other
two keep working. docs/strata.md, "Read-only connections".
"""
from __future__ import annotations

import copy
import json
import os
import re
import sys

POOLERS = (("engine-pooler-tx", "transaction"), ("engine-pooler-session", "session"))
READ_POOLER = ("engine-pooler-read", "transaction")   # type ro: the region's replicas only (opt-in)
CLOSED = ["hostnossl all all 0.0.0.0/0 reject", "hostnossl all all ::/0 reject",
          "host all all 0.0.0.0/0 reject", "host all all ::/0 reject"]
AUTH_QUERY = "SELECT usename, passwd FROM _cp_pooler.lookup($1)"
PARAMETERS = {
    "max_client_conn": "2000",
    "default_pool_size": "10",
    "max_db_connections": "40",           # per project database, across its logins
    "client_login_timeout": "15",         # a client that doesn't finish signing in is dropped
    "query_wait_timeout": "60",
    "log_connections": "1", "log_disconnections": "1", "log_pooler_errors": "1",
    "max_prepared_statements": "100",     # prepared statements in transaction mode
    # An idle server connection closes after 30 s (PgBouncer's default is 600). Above all for the
    # auth query's pools: with no auth_dbname there is one per (project database, pod), each holding a
    # `cp_pooler_auth` connection, and the role's limit (endpoint.size_auth_limit) must not fill up
    # with idle ones (TM-PGEP-13). A pool in use keeps reusing its connections; one idle for 30 s
    # opens a new one on its next transaction.
    "server_idle_timeout": "30",
    # PgBouncer keeps a small entry (about 3 kB) for every name tried at a database until that
    # database's pools have been idle this long; the lookup answers every name (TM-PGEP-12), so a
    # prober's made-up names are freed 2 minutes after it stops instead of an hour (the default).
    "autodb_idle_timeout": "120",
}
# TLS: CloudNativePG writes PgBouncer's client TLS itself (client_tls_sslmode=prefer by default, the
# cluster's certificate). Since 1.30 it also accepts client_tls_sslmode (and auth_type, auth_user, the
# TLS ciphers and server_tls_sslmode) as parameters; we set none of them (CNPG_OWN_PARAMETERS):
# plaintext is refused by pg_hba, whose first rules reject every hostnossl connection (CLOSED) and
# whose project rules are hostssl only, and auth_type stays CloudNativePG's hba.
# CloudNativePG's pgbouncer.ini (pkg/management/pgbouncer/config/config.go) also sets
# `auth_dbname = postgres` (since 1.28; 1.25 set none): the auth query runs in `postgres` whatever
# database the client names (control_plane/strata/pipelines/endpoint.py installs the lookup there).
# The parameters CloudNativePG 1.30.2 accepts (internal/webhook/v1/pooler_webhook.go at v1.30.2,
# AllowedPgbouncerGenericConfigurationParameters); anything else is refused at admission.
CNPG_ALLOWED_PARAMETERS = frozenset((
    "application_name_add_host", "auth_type", "auth_user", "autodb_idle_timeout", "cancel_wait_timeout",
    "client_idle_timeout", "client_login_timeout", "client_tls_ciphers", "client_tls_sslmode",
    "client_tls13_ciphers", "default_pool_size", "disable_pqexec", "dns_max_ttl", "dns_nxdomain_ttl",
    "idle_transaction_timeout", "ignore_startup_parameters", "listen_backlog", "log_connections",
    "log_disconnections", "log_pooler_errors", "log_stats", "max_client_conn", "max_db_connections",
    "max_packet_size", "max_prepared_statements", "max_user_connections", "min_pool_size", "pkt_buf",
    "query_timeout", "query_wait_timeout", "reserve_pool_size", "reserve_pool_timeout", "sbuf_loopcnt",
    "server_check_delay", "server_check_query", "server_connect_timeout", "server_fast_close",
    "server_idle_timeout", "server_lifetime", "server_login_retry", "server_reset_query",
    "server_reset_query_always", "server_round_robin", "server_tls_ciphers", "server_tls13_ciphers",
    "server_tls_protocols", "server_tls_sslmode", "stats_period", "suspend_timeout", "tcp_defer_accept",
    "tcp_keepalive", "tcp_keepcnt", "tcp_keepidle", "tcp_keepintvl", "tcp_socket_buffer",
    "tcp_user_timeout", "track_extra_parameters", "verbose",
))
# Allowed, but CloudNativePG's (or pg_hba's) to decide: PARAMETERS never sets them.
CNPG_OWN_PARAMETERS = frozenset(("auth_type", "auth_user", "client_tls_sslmode", "server_tls_sslmode"))
# ---- the pooler pods (deploy/aws/policies: digests, requests, restricted security) ----
# Every Pooler's pod, from Pooler.spec.template, which CloudNativePG (1.30, pkg/specs/pgbouncer/
# deployments.go) merges with its own: it keeps our pgbouncer image (an image in the template wins
# over spec.pgbouncer.image, an image catalog and the operator's default: internal/controller/
# pooler_image.go) and every container's resources (the init container gets the Pooler's own only
# where the template sets none); it sets the pod's and both containers' securityContext itself
# (non-root uid 998, gid and fsGroup 996, drop ALL, read-only root, not privileged, no privilege
# escalation, RuntimeDefault seccomp: the values below, written here too so the manifest says so);
# it mounts an emptyDir at /controller (PgBouncer's config, socket and temporary files:
# /controller/tmp) and the cluster's CA and server certificate as secrets; no host namespaces, no
# hostPath. The init container `bootstrap-controller` runs the operator's own image (the operator's
# install pins that, not this file).
# The PgBouncer image the operator ships with (1.30.2's DefaultPgbouncerImage, pgbouncer:1.26.1),
# pinned by digest (the multi-arch index): the 2026-11-12 build (tag 1.26.1-202611121015-trixie),
# the newest one at least two weeks old; the 1.26.1 tag has since moved to rebuilds of the same
# PgBouncer package on a newer Debian base, which Renovate proposes once they are two weeks old.
# Update it with the operator. 1.26.1 fixes the pre-authentication crashes and hangs of 1.23 to
# 1.26.0 (CVE-2026-6664, -6668, -19888, -107348, -107349) and the SCRAM impersonation
# CVE-2026-107350. Not affected by CVE-2025-12819 either way: the auth_query is schema-qualified,
# lookup() pins its search_path, and the engine (Postgres 17) doesn't report search_path, which
# PgBouncer 1.26 tracks by default only on Postgres 18.
# PGBOUNCER_IMAGE in the environment replaces it, pinned the same way or refused (the operator
# upgrade rehearsal first deploys the previous pin: deploy/ci/cnpg-upgrade-from.env).
PGBOUNCER_IMAGE = os.environ.get("PGBOUNCER_IMAGE") or (
    "ghcr.io/cloudnative-pg/pgbouncer:1.26.1"
    "@sha256:6c91fd7383b8b098bc0c3b71dba4e98bd568c0d301b9fc66027fbc23259c6a7d")
if not re.fullmatch(r"ghcr\.io/cloudnative-pg/pgbouncer:[A-Za-z0-9][A-Za-z0-9._-]*@sha256:[0-9a-f]{64}", PGBOUNCER_IMAGE):
    raise SystemExit("PGBOUNCER_IMAGE must be ghcr.io/cloudnative-pg/pgbouncer:<tag>@sha256:<digest>, "
                     f"not {PGBOUNCER_IMAGE!r}")
SECURITY_CONTEXT = {
    "runAsNonRoot": True, "allowPrivilegeEscalation": False, "privileged": False,
    "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
    "seccompProfile": {"type": "RuntimeDefault"},
}
POD_SECURITY_CONTEXT = {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}}
# PgBouncer itself is small; memory grows with TLS clients (max_client_conn 2000, tens of kB each)
# plus the operator's manager process beside it. No CPU limit (throttling would stall every pool).
PGBOUNCER_RESOURCES = {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}}
BOOTSTRAP_RESOURCES = {"requests": {"cpu": "50m", "memory": "32Mi"}, "limits": {"memory": "128Mi"}}


def pod_template() -> dict:
    """Pooler.spec.template: the label the NetworkPolicy selects, and the hardened pod."""
    return {
        "metadata": {"labels": {"strata.dev/pg-endpoint": "true"}},
        "spec": {
            "securityContext": copy.deepcopy(POD_SECURITY_CONTEXT),
            "containers": [{"name": "pgbouncer", "image": PGBOUNCER_IMAGE,
                            "resources": copy.deepcopy(PGBOUNCER_RESOURCES),
                            "securityContext": copy.deepcopy(SECURITY_CONTEXT)}],
            "initContainers": [{"name": "bootstrap-controller",
                                "resources": copy.deepcopy(BOOTSTRAP_RESOURCES),
                                "securityContext": copy.deepcopy(SECURITY_CONTEXT)}],
        },
    }
# ---- end of the pooler pods ----

NLB_ANNOTATIONS = {
    "service.beta.kubernetes.io/aws-load-balancer-type": "external",
    "service.beta.kubernetes.io/aws-load-balancer-nlb-target-type": "ip",
    "service.beta.kubernetes.io/aws-load-balancer-scheme": "internet-facing",
    "service.beta.kubernetes.io/aws-load-balancer-target-group-attributes": "preserve_client_ip.enabled=true",
    "service.beta.kubernetes.io/aws-load-balancer-attributes": "load_balancing.cross_zone.enabled=true",
}


def poolers(read: bool) -> list[tuple[str, str, str]]:
    """(name, pool mode, CloudNativePG type) of every Pooler wanted."""
    out = [(name, pool_mode, "rw") for name, pool_mode in POOLERS]
    if read:
        out.append((READ_POOLER[0], READ_POOLER[1], "ro"))
    return out


def manifests(mode: str, current: dict[str, list[str]] | None, source_cidrs: list[str],
              read: bool = False) -> list[dict]:
    if mode not in ("rehearsal", "staging"):
        raise SystemExit("mode is rehearsal or staging")
    for c in source_cidrs:
        if c in ("0.0.0.0/0", "::/0") and len(source_cidrs) > 1:
            raise SystemExit("0.0.0.0/0 with other ranges makes no sense")
    out = []
    for name, pool_mode, kind in poolers(read):
        spec = {
            "cluster": {"name": "engine"}, "instances": 2, "type": kind,
            "pgbouncer": {"poolMode": pool_mode, "authQuerySecret": {"name": "engine-pooler-auth"},
                          "authQuery": AUTH_QUERY, "parameters": dict(PARAMETERS),
                          "pg_hba": list((current or {}).get(name) or CLOSED)},
            "template": pod_template(),
        }
        if mode == "staging":
            svc = {"metadata": {"labels": {"strata.dev/pg-endpoint": "true"}, "annotations": dict(NLB_ANNOTATIONS)},
                   "spec": {"type": "LoadBalancer"}}
            if source_cidrs:
                svc["spec"]["loadBalancerSourceRanges"] = list(source_cidrs)
            spec["serviceTemplate"] = svc
        out.append({"apiVersion": "postgresql.cnpg.io/v1", "kind": "Pooler", "metadata": {"name": name}, "spec": spec})
    # Only the pooler port, and the metrics port from inside the cluster.
    out.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "engine-pooler"},
                "spec": {"podSelector": {"matchLabels": {"strata.dev/pg-endpoint": "true"}}, "policyTypes": ["Ingress"],
                         "ingress": [{"ports": [{"port": 5432, "protocol": "TCP"}]},
                                     {"from": [{"namespaceSelector": {}}], "ports": [{"port": 9127, "protocol": "TCP"}]}]}})
    return out


def _switch(v: str) -> bool:
    if v not in ("on", "off"):
        raise SystemExit(f"the read pooler is on or off, not {v!r}")
    return v == "on"


def main(argv: list[str]) -> int:
    if argv[0] == "manifests":
        mode, cur = argv[1], argv[2]
        current = None if cur == "-" else json.loads(open(cur).read() or "{}")
        cidrs = [c for c in (argv[3] if len(argv) > 3 else "").split(",") if c]
        read = _switch(argv[4] if len(argv) > 4 else "off")
        print(json.dumps({"apiVersion": "v1", "kind": "List", "items": manifests(mode, current, cidrs, read)}))
        return 0
    if argv[0] == "poolers":
        print(",".join(name for name, _, _ in poolers(_switch(argv[1] if len(argv) > 1 else "off"))))
        return 0
    if argv[0] == "host":
        svc = json.loads(open(argv[1]).read() or "{}")
        ing = ((svc.get("status") or {}).get("loadBalancer") or {}).get("ingress") or [{}]
        print(ing[0].get("hostname") or ing[0].get("ip") or "")
        return 0
    raise SystemExit(f"unknown command {argv[0]}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
