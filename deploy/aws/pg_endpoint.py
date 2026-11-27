"""The public Postgres endpoint's Kubernetes objects (deploy.sh pg-endpoint; docs/strata.md, "Connect
with a Postgres client"; deploy/aws/README.md, "Postgres endpoint").

    python3 pg_endpoint.py manifests <rehearsal|staging> <current-hba.json|-> [source-cidrs]   -> JSON list
    python3 pg_endpoint.py host <service.json>                                             -> the NLB's name

Two CloudNativePG Poolers on the `engine` cluster: `engine-pooler-tx` (transaction mode) and
`engine-pooler-session` (session mode). Their authentication is Strata's own: auth_query
`SELECT usename, passwd FROM _cp_pooler.lookup($1)` as `cp_pooler_auth` (the control plane creates
the role and the function; its password is in the `engine-pooler-auth` basic-auth secret), and the
pg_hba rules the controller writes (strata/pipelines/pooler.py). A new Pooler starts closed (TLS
only, then reject everything); an existing one keeps the rules it has, so a deploy never reopens or
wipes a project's allow-list. TLS is required of clients (client_tls_sslmode=require) and served
with the cluster's certificate.

On AWS each Pooler's Service is a Network Load Balancer (the AWS Load Balancer Controller): TCP
passthrough, IP targets, client IP preservation on (PgBouncer must see the client's address to
apply the allow-list; terminating TLS on the load balancer would hide it), internet-facing. On kind
(rehearsal) the Services stay ClusterIP: there is no load balancer there.
"""
from __future__ import annotations

import json
import sys

POOLERS = (("engine-pooler-tx", "transaction"), ("engine-pooler-session", "session"))
CLOSED = ["hostnossl all all 0.0.0.0/0 reject", "hostnossl all all ::/0 reject",
          "host all all 0.0.0.0/0 reject", "host all all ::/0 reject"]
AUTH_QUERY = "SELECT usename, passwd FROM _cp_pooler.lookup($1)"
PARAMETERS = {
    "client_tls_sslmode": "require",      # no plaintext from clients (and hostnossl rules reject it too)
    "max_client_conn": "2000",
    "default_pool_size": "10",
    "max_db_connections": "40",           # per project database, across its logins
    "client_login_timeout": "15",         # a client that doesn't finish signing in is dropped
    "query_wait_timeout": "60",
    "log_connections": "1", "log_disconnections": "1", "log_pooler_errors": "1",
    "max_prepared_statements": "100",     # prepared statements in transaction mode
}
NLB_ANNOTATIONS = {
    "service.beta.kubernetes.io/aws-load-balancer-type": "external",
    "service.beta.kubernetes.io/aws-load-balancer-nlb-target-type": "ip",
    "service.beta.kubernetes.io/aws-load-balancer-scheme": "internet-facing",
    "service.beta.kubernetes.io/aws-load-balancer-target-group-attributes": "preserve_client_ip.enabled=true",
    "service.beta.kubernetes.io/aws-load-balancer-attributes": "load_balancing.cross_zone.enabled=true",
}


def manifests(mode: str, current: dict[str, list[str]] | None, source_cidrs: list[str]) -> list[dict]:
    if mode not in ("rehearsal", "staging"):
        raise SystemExit("mode is rehearsal or staging")
    for c in source_cidrs:
        if c in ("0.0.0.0/0", "::/0") and len(source_cidrs) > 1:
            raise SystemExit("0.0.0.0/0 with other ranges makes no sense")
    out = []
    for name, pool_mode in POOLERS:
        spec = {
            "cluster": {"name": "engine"}, "instances": 2, "type": "rw",
            "pgbouncer": {"poolMode": pool_mode, "authQuerySecret": {"name": "engine-pooler-auth"},
                          "authQuery": AUTH_QUERY, "parameters": dict(PARAMETERS),
                          "pg_hba": list((current or {}).get(name) or CLOSED)},
            "template": {"metadata": {"labels": {"strata.dev/pg-endpoint": "true"}}, "spec": {"containers": []}},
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


def main(argv: list[str]) -> int:
    if argv[0] == "manifests":
        mode, cur = argv[1], argv[2]
        current = None if cur == "-" else json.loads(open(cur).read() or "{}")
        cidrs = [c for c in (argv[3] if len(argv) > 3 else "").split(",") if c]
        print(json.dumps({"apiVersion": "v1", "kind": "List", "items": manifests(mode, current, cidrs)}))
        return 0
    if argv[0] == "host":
        svc = json.loads(open(argv[1]).read() or "{}")
        ing = ((svc.get("status") or {}).get("loadBalancer") or {}).get("ingress") or [{}]
        print(ing[0].get("hostname") or ing[0].get("ip") or "")
        return 0
    raise SystemExit(f"unknown command {argv[0]}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
