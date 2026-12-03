"""Staging's flows against every NetworkPolicy, as the VPC CNI's network policy agent enforces them
(deploy/aws/README.md, "Turning on NetworkPolicy enforcement"; `deploy.sh netpol-check` proves the
same in a real cluster).

The kind rehearsal proves each policy with kindnet, but staging has flows kind doesn't (the ALB and
the NLBs, RDS, ElastiCache, the peered region's store, S3, STS, Secrets Manager), and the VPC CNI
enforces differently in two ways that matter here:

  - Egress is filtered before kube-proxy's DNAT: a pod dialling a Service is checked against the
    Service's ClusterIP and port. The network policy controller adds a Service's ClusterIP to an
    egress rule when the rule's podSelector matches the Service's selector (as a label set), in the
    namespaces the rule selects, and maps the rule's port (the pods' port) to the Service's port
    through a *numeric* targetPort. A named targetPort, or a selector the Service doesn't carry,
    leaves the ClusterIP out and the flow is dropped on EKS while it works on kind.
  - ipBlock matches pod addresses too (they are VPC addresses), and the agent always admits the
    node's own address (kubelet probes). Health checks of the ALB and NLBs come from the load
    balancers' private addresses in the VPC; an NLB with client IP preservation delivers the client's
    own public address.

Each flow is evaluated under that model *and* under kindnet's (after DNAT: the destination pod and
its port), and must have the same outcome under both: what staging relies on is what the rehearsal
proves. Each flow also names the NetworkPolicies that decide it (selecting its source for egress
or its destination for ingress), so the table stays honest when a policy is added or renamed.

The chart's policies are rendered with helm (CP_NETPOL_REQUIRE_HELM=1, as CI's infra job sets,
fails instead of skipping without it). `python tests/test_netpol_staging_flows.py` prints the table.
"""
from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy/helm/control-plane"
AWS = ROOT / "deploy/aws"
HELM = os.environ.get("HELM") or shutil.which("helm")
REQUIRE_HELM = os.environ.get("CP_NETPOL_REQUIRE_HELM") == "1"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mail = _load("netpol_mail", AWS / "mail.py")
pg_endpoint = _load("netpol_pg_endpoint", AWS / "pg_endpoint.py")
cache = _load("netpol_cache", AWS / "cache.py")
netpol_check = _load("netpol_check", AWS / "netpol_check.py")
netpol_probe = _load("netpol_probe", AWS / "k8s/netpol_probe.py")

# Every file that makes a NetworkPolicy, and where it applies. A new one must be added here (and its
# flows to FLOWS): test_every_network_policy_source_is_modelled.
INVENTORY = {
    "deploy/helm/control-plane/templates/networkpolicy.yaml": "staging",   # API, controller
    "deploy/helm/control-plane/templates/sandbox.yaml": "staging",         # analytics and dbt workers
    "deploy/aws/k8s/engine-netpol.yaml": "staging",                        # the engine's instances
    "deploy/aws/k8s/cache.yaml": "staging",                                # Strata Cache, its TLS proxy
    "deploy/aws/k8s/capacity.yaml": "staging",                             # the capacity test's namespace
    "deploy/monitoring/k8s/monitoring.yaml": "staging",                    # Prometheus, Alertmanager, KSM
    "deploy/aws/pg_endpoint.py": "staging",                                # engine-pooler (the NLBs' poolers)
    "deploy/aws/mail.py": "staging",                                       # cp-mail (Mailpit or Postfix)
    "deploy/aws/k8s/valkey.yaml": "rehearsal",                             # ElastiCache on staging
}


# ---- the policies, as staging applies them ----------------------------------------------------------

def _helm(*values: str) -> list[dict]:
    if not HELM:
        if REQUIRE_HELM:
            pytest.fail("helm is required (CP_NETPOL_REQUIRE_HELM=1) but not installed")
        pytest.skip("helm is not installed")
    out = subprocess.run([HELM, "template", "cp", str(CHART), "-n", "cp", *values],
                         capture_output=True, text=True, check=True, cwd=ROOT).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def _placeholders(text: str) -> str:
    # deploy.sh's sed substitutions: numbers where a number goes, the namespace where it is named.
    text = text.replace("__CP_NAMESPACE__", "cp").replace("__CACHE_PROXY_REPLICAS__", "2")
    return re.sub(r"__[A-Z_]+__", "x", text)


def _yaml_file(rel: str, namespace: str | None = None) -> list[dict]:
    docs = [d for d in yaml.safe_load_all(_placeholders((ROOT / rel).read_text())) if d]
    for d in docs:
        if namespace and not d.get("metadata", {}).get("namespace"):
            d["metadata"]["namespace"] = namespace
    return docs


@dataclass
class Staging:
    policies: list[dict]
    services: dict[str, "Svc"]


def staging(standby: bool = False, mail_mode: str = "relay") -> Staging:
    values = ["-f", "deploy/aws/values-staging.yaml"]
    if standby:
        values += ["-f", "deploy/aws/values-staging-standby.yaml"]
    chart = _helm(*values)
    docs = list(chart)
    for d in docs:
        d.setdefault("metadata", {}).setdefault("namespace", "cp")
    docs += _yaml_file("deploy/aws/k8s/engine-netpol.yaml", "cp")
    docs += _yaml_file("deploy/aws/k8s/cache.yaml")
    docs += _yaml_file("deploy/aws/k8s/capacity.yaml", "cp-capacity")
    docs += _yaml_file("deploy/monitoring/k8s/monitoring.yaml")
    for d in pg_endpoint.manifests("staging", None, [], read=True):
        d.setdefault("metadata", {}).setdefault("namespace", "cp")
        docs.append(d)
    target = {"capture": 1025, "relay": mail.PORT, "direct": mail.PORT}[mail_mode]
    docs.append(mail.network_policy(mail_mode, target))
    docs.append(mail.service("mailpit" if mail_mode == "capture" else "postfix", target))
    docs.append(cache.service("staging", []))
    policies = [d for d in docs if d.get("kind") == "NetworkPolicy"]
    services = {f"{d['metadata'].get('namespace', 'cp')}/{d['metadata']['name']}": Svc.of(d)
                for d in docs if d.get("kind") == "Service"}
    services.update(MANAGED_SERVICES)
    return Staging(policies, services)


# ---- the model --------------------------------------------------------------------------------------

SERVICE_CIDR = ipaddress.ip_network("172.20.0.0/16")   # EKS's default for a 10.x VPC


@dataclass(frozen=True)
class Pod:
    name: str
    ns: str
    labels: tuple
    ip: str
    ports: tuple = ()          # (name, number): named container ports, for a Service's targetPort
    host_network: bool = False

    @property
    def label_map(self) -> dict:
        return dict(self.labels)


@dataclass(frozen=True)
class Addr:
    """Something outside the pod network: a load balancer, RDS, the internet, the node itself."""
    name: str
    ip: str
    node: bool = False         # the pod's own node (kubelet probes): the agent always admits it


@dataclass
class Svc:
    ns: str
    name: str
    selector: dict
    ports: list = field(default_factory=list)   # (port, targetPort int|str, protocol)
    cluster_ip: str = "172.20.10.10"

    @classmethod
    def of(cls, d: dict) -> "Svc":
        spec = d.get("spec") or {}
        ports = [(p["port"], p.get("targetPort", p["port"]), p.get("protocol", "TCP")) for p in spec.get("ports") or []]
        return cls(d["metadata"].get("namespace", "cp"), d["metadata"]["name"], spec.get("selector") or {}, ports)


def _pod(name: str, ns: str, ip: str, labels: dict, ports: tuple = (), host_network: bool = False) -> Pod:
    return Pod(name, ns, tuple(sorted(labels.items())), ip, ports, host_network)


CP = {"app.kubernetes.io/name": "control-plane", "app.kubernetes.io/instance": "cp"}
SANDBOX = {"app.kubernetes.io/name": "control-plane-sandbox", "app.kubernetes.io/instance": "cp"}
HTTP = (("http", 8080),)
ENGINE_PORTS = (("postgresql", 5432), ("metrics", 9187), ("status", 8000))

# Pods: their real labels (the chart, deploy.sh's manifests, CloudNativePG's), addresses in the
# primary VPC (10.0.0.0/16: pods get VPC addresses from the VPC CNI).
API = _pod("api", "cp", "10.0.1.10", {**CP, "app.kubernetes.io/component": "api"}, HTTP)
CONTROLLER = _pod("controller", "cp", "10.0.1.11", {**CP, "app.kubernetes.io/component": "controller"})
MIGRATE = _pod("migrate job", "cp", "10.0.1.12", {**CP, "app.kubernetes.io/component": "migrate"})
ANALYTICS = _pod("analytics worker", "cp", "10.0.1.20", {**SANDBOX, "app.kubernetes.io/component": "sandbox"},
                 (("http", 8090),))
DBT = _pod("dbt worker", "cp", "10.0.1.21", {**SANDBOX, "app.kubernetes.io/component": "sandbox-dbt"},
           (("http", 8090),))
ENGINE_PRIMARY = _pod("engine primary", "cp", "10.0.2.30", {
    "cnpg.io/cluster": "engine", "cnpg.io/instanceName": "engine-1", "cnpg.io/podRole": "instance",
    "cnpg.io/instanceRole": "primary", "role": "primary"}, ENGINE_PORTS)
ENGINE_REPLICA = _pod("engine replica", "cp", "10.0.3.31", {
    "cnpg.io/cluster": "engine", "cnpg.io/instanceName": "engine-2", "cnpg.io/podRole": "instance",
    "cnpg.io/instanceRole": "replica", "role": "replica"}, ENGINE_PORTS)
ENGINE_JOB = _pod("engine join/backup job", "cp", "10.0.1.32", {"cnpg.io/cluster": "engine", "cnpg.io/jobRole": "join"})
# CloudNativePG labels a pooler's pods with the cluster too (hence engine-netpol's DoesNotExist).
POOLER = _pod("pooler (tx)", "cp", "10.0.1.40", {
    "cnpg.io/cluster": "engine", "cnpg.io/poolerName": "engine-pooler-tx", "cnpg.io/podRole": "pooler",
    "strata.dev/pg-endpoint": "true"}, (("pgbouncer", 5432), ("metrics", 9127)))
POOLER_READ = _pod("pooler (read)", "cp", "10.0.1.41", {
    "cnpg.io/cluster": "engine", "cnpg.io/poolerName": "engine-pooler-read", "cnpg.io/podRole": "pooler",
    "strata.dev/pg-endpoint": "true"}, (("pgbouncer", 5432),))
POSTFIX = _pod("postfix", "cp", "10.0.1.50", {**mail.PART_OF, "app.kubernetes.io/name": "cp-mail",
                                             "app.kubernetes.io/component": "postfix"})
MAILPIT = _pod("mailpit", "cp", "10.0.1.51", {**mail.PART_OF, "app.kubernetes.io/name": "cp-mail",
                                             "app.kubernetes.io/component": "mailpit"})
TOUR = _pod("tour job", "cp", "10.0.1.60", {"cp-tour": "job"})
CANARY = _pod("uptime canary", "cp", "10.0.1.61", {"job-name": "canary-1"})
ISOLATION_CANARY = _pod("isolation canary", "cp", "10.0.1.62", {"app.kubernetes.io/part-of": "cp-isolation-canary"})
DRILL_JOB = _pod("restore drill job", "cp", "10.0.1.63", {"app.kubernetes.io/part-of": "cp-restore-drill"})
DRILL_ENGINE = _pod("restore drill's cluster", "cp", "10.0.1.64", {"cnpg.io/cluster": "engine-restore-drill",
                                                                  "cnpg.io/podRole": "instance"})
DATASETS = _pod("datasets job", "cp", "10.0.1.65", {"cp-datasets": "sync"})
UNKNOWN = _pod("an unknown pod in cp", "cp", "10.0.1.99", {"cp-netpol-check": "probe"})
FOREIGN = _pod("a pod in another namespace", "default", "10.0.4.99", {"app": "anything"})
CACHE = _pod("strata-cache (Valkey)", "cp-cache", "10.0.5.10", {"app.kubernetes.io/name": "strata-cache",
                                                                "app.kubernetes.io/part-of": "strata-cache"})
PROXY = _pod("cache proxy", "cp-cache", "10.0.5.11", {"app.kubernetes.io/name": "cache-proxy",
                                                       "app.kubernetes.io/part-of": "strata-cache"})
PROMETHEUS = _pod("prometheus", "cp-monitoring", "10.0.6.10", {"app": "prometheus"})
ALERTMANAGER = _pod("alertmanager", "cp-monitoring", "10.0.6.11", {"app": "alertmanager"})
KSM = _pod("kube-state-metrics", "cp-monitoring", "10.0.6.12", {"app": "kube-state-metrics"})
OPERATOR = _pod("cnpg operator", "cnpg-system", "10.0.7.10", {"app.kubernetes.io/name": "cloudnative-pg"})
ESO = _pod("external secrets operator", "external-secrets", "10.0.7.20", {"app.kubernetes.io/name": "external-secrets"})
KYVERNO = _pod("kyverno", "kyverno", "10.0.7.30", {"app.kubernetes.io/component": "admission-controller"})
COREDNS = _pod("coredns", "kube-system", "10.0.8.10", {"k8s-app": "kube-dns", "eks.amazonaws.com/component": "coredns"})
LBC = _pod("aws-load-balancer-controller", "kube-system", "10.0.8.11", {"app.kubernetes.io/name": "aws-load-balancer-controller"})
METRICS_SERVER = _pod("metrics-server", "kube-system", "10.0.8.12", {"k8s-app": "metrics-server"})
GVISOR = _pod("gvisor installer", "kube-system", "10.0.8.13", {"app.kubernetes.io/name": "cp-gvisor-installer"})
VAULT = _pod("test vault", "cp-testing", "10.0.9.10", {"app": "vault"})
CAP_API = _pod("capacity API", "cp-capacity", "10.0.10.10", {"app": "cp-cap-api"})
CAP_LOAD = _pod("capacity load generator", "cp-capacity", "10.0.10.11", {"app": "cp-capacity"})

# Outside the pod network.
NODE = Addr("kubelet (the pod's node)", "10.0.0.20", node=True)
ALB = Addr("ALB (IP targets; its health checks too)", "10.0.48.10")
NLB = Addr("NLB health check", "10.0.49.20")
CLIENT = Addr("a client's public address (NLB, client IP kept)", "203.0.113.7")
NAT = Addr("the VPC's NAT address (tour via the NLB)", "198.51.100.9")
PEER_POD = Addr("an address in the peered VPC", "10.1.1.10")
RDS = Addr("RDS store", "10.0.64.5")
PEER_RDS = Addr("the peered region's RDS store", "10.1.64.5")
ELASTICACHE = Addr("ElastiCache Valkey", "10.0.2.40")
S3 = Addr("S3", "52.216.10.10")
STS = Addr("STS (IRSA)", "54.239.29.25")
SECRETS_MANAGER = Addr("Secrets Manager", "3.218.180.1")
SES = Addr("SES SMTP", "52.0.31.1")
INTERNET = Addr("the internet (GitHub, webhooks)", "140.82.112.3")
SIGSTORE = Addr("Sigstore TUF / Rekor, ECR", "151.101.1.1")
GCS = Addr("storage.googleapis.com", "142.250.1.128")
VPC_DNS = Addr("the VPC resolver", "10.0.0.2")
EKS_API = Addr("the Kubernetes API (EKS's ENIs)", "10.0.0.250")
IMDS = Addr("the node's metadata service", "169.254.169.254")

# Services deploy.sh doesn't render from this repo (CloudNativePG's, EKS's), as they are made.
MANAGED_SERVICES = {
    "cp/engine-rw": Svc("cp", "engine-rw", {"cnpg.io/cluster": "engine", "cnpg.io/instanceRole": "primary"},
                        [(5432, 5432, "TCP")], "172.20.20.1"),
    "cp/engine-ro": Svc("cp", "engine-ro", {"cnpg.io/cluster": "engine", "cnpg.io/instanceRole": "replica"},
                        [(5432, 5432, "TCP")], "172.20.20.2"),
    "cp/engine-pooler-tx": Svc("cp", "engine-pooler-tx", {"cnpg.io/poolerName": "engine-pooler-tx"},
                               [(5432, "pgbouncer", "TCP")], "172.20.20.3"),
    "kube-system/kube-dns": Svc("kube-system", "kube-dns", {"k8s-app": "kube-dns"},
                                [(53, 53, "UDP"), (53, 53, "TCP")], "172.20.0.10"),
    "default/kubernetes": Svc("default", "kubernetes", {}, [(443, 443, "TCP")], "172.20.0.1"),
    "cp-testing/vault": Svc("cp-testing", "vault", {"app": "vault"}, [(8200, 8200, "TCP")], "172.20.20.4"),
}
SERVICE_BACKENDS = {"default/kubernetes": EKS_API}   # a Service without a selector: its endpoints


def _matches(sel: dict | None, labels: dict) -> bool:
    if sel is None:
        return False
    for k, v in (sel.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for e in sel.get("matchExpressions") or []:
        k, op, vals = e["key"], e["operator"], e.get("values") or []
        if op == "In" and labels.get(k) not in vals:
            return False
        if op == "NotIn" and labels.get(k) in vals:
            return False
        if op == "Exists" and k not in labels:
            return False
        if op == "DoesNotExist" and k in labels:
            return False
    return True


def _ns_labels(ns: str) -> dict:
    return {"kubernetes.io/metadata.name": ns}


def _in_block(block: dict, ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    net = ipaddress.ip_network(block["cidr"])
    if a.version != net.version or a not in net:
        return False
    return not any(a in ipaddress.ip_network(x) for x in block.get("except") or [] if ipaddress.ip_network(x).version == a.version)


def _types(p: dict) -> list[str]:
    spec = p["spec"]
    return spec.get("policyTypes") or (["Ingress"] + (["Egress"] if "egress" in spec else []))


def _selecting(policies: list[dict], pod: Pod, kind: str) -> list[dict]:
    return [p for p in policies if p["metadata"].get("namespace", "cp") == pod.ns
            and _matches(p["spec"].get("podSelector") or {}, pod.label_map) and kind in _types(p)]


def _port_ok(rule: dict, port: int, proto: str) -> bool:
    ports = rule.get("ports")
    if not ports:
        return True
    return any(p.get("port") in (None, port) and p.get("protocol", "TCP") == proto for p in ports)


def _peer_pod(peer: dict, policy_ns: str, pod: Pod) -> bool:
    if "ipBlock" in peer:
        return _in_block(peer["ipBlock"], pod.ip)   # pod addresses are VPC addresses: ipBlock sees them
    ns_ok = _matches(peer["namespaceSelector"], _ns_labels(pod.ns)) if "namespaceSelector" in peer else pod.ns == policy_ns
    return ns_ok and (_matches(peer["podSelector"], pod.label_map) if "podSelector" in peer else True)


def _target_number(svc: Svc, sp: tuple, dst) -> int | None:
    tp = sp[1]
    if isinstance(tp, int):
        return tp
    return dict(getattr(dst, "ports", ())).get(tp)


def ingress_ok(st: Staging, src, dst, port: int, proto: str = "TCP") -> bool:
    if not isinstance(dst, Pod):
        return True
    pols = _selecting(st.policies, dst, "Ingress")
    if not pols or dst.host_network or (isinstance(src, Addr) and src.node):
        return True
    for p in pols:
        for rule in p["spec"].get("ingress") or []:
            if not _port_ok(rule, port, proto):
                continue
            peers = rule.get("from")
            if not peers:
                return True
            for peer in peers:
                if isinstance(src, Pod) and _peer_pod(peer, p["metadata"].get("namespace", "cp"), src):
                    return True
                if isinstance(src, Addr) and "ipBlock" in peer and _in_block(peer["ipBlock"], src.ip):
                    return True
    return False


def egress_ok(st: Staging, src, dst, port: int, svc: Svc | None, proto: str = "TCP", model: str = "vpc-cni") -> bool:
    """model "vpc-cni": a Service is matched by its ClusterIP and port (before DNAT); "kind": the
    destination pod and its port (after DNAT)."""
    if not isinstance(src, Pod) or src.host_network:
        return True
    pols = _selecting(st.policies, src, "Egress")
    if not pols:
        return True
    sp = None
    if svc is not None:
        sp = next((x for x in svc.ports if x[0] == port and x[2] == proto), None)
        assert sp, f"{svc.ns}/{svc.name} has no port {port}/{proto}"
    target = _target_number(svc, sp, dst) if svc is not None else port
    for p in pols:
        pns = p["metadata"].get("namespace", "cp")
        for rule in p["spec"].get("egress") or []:
            peers = rule.get("to")
            if model == "vpc-cni" and svc is not None:
                # The ClusterIP is in the rule when a peer selects the Service (its selector as a
                # label set) and the rule's port maps to the Service's port through a numeric targetPort.
                if rule.get("ports"):
                    mapped = any(isinstance(sp[1], int) and pr.get("port") == sp[1] and pr.get("protocol", "TCP") == proto
                                 for pr in rule["ports"])
                else:
                    mapped = True
                if not peers:
                    if _port_ok(rule, port, proto):
                        return True
                    continue
                for peer in peers:
                    if "ipBlock" in peer:
                        if _in_block(peer["ipBlock"], svc.cluster_ip) and _port_ok(rule, port, proto):
                            return True
                        continue
                    if not svc.selector or not mapped:
                        continue
                    ns_ok = (_matches(peer["namespaceSelector"], _ns_labels(svc.ns)) if "namespaceSelector" in peer
                             else svc.ns == pns)
                    if ns_ok and (_matches(peer["podSelector"], svc.selector) if "podSelector" in peer else True):
                        return True
                continue
            # A pod or an address directly, or kind's view of a Service: its backend and target port.
            want = target if svc is not None else port
            if not _port_ok(rule, want, proto):
                continue
            if not peers:
                return True
            for peer in peers:
                if isinstance(dst, Pod) and _peer_pod(peer, pns, dst):
                    return True
                if isinstance(dst, Addr) and "ipBlock" in peer and _in_block(peer["ipBlock"], dst.ip):
                    return True
    return False


def deciders(st: Staging, src, dst) -> set[str]:
    names = set()
    if isinstance(src, Pod):
        names |= {p["metadata"]["name"] for p in _selecting(st.policies, src, "Egress")}
    if isinstance(dst, Pod):
        names |= {p["metadata"]["name"] for p in _selecting(st.policies, dst, "Ingress")}
    return names


@dataclass(frozen=True)
class Flow:
    what: str
    src: object
    dst: object
    port: int
    allow: bool
    policies: tuple            # the NetworkPolicies selecting the source (egress) or destination (ingress)
    svc: str | None = None     # "<ns>/<name>" when the source dials a Service
    proto: str = "TCP"
    note: str = ""


def allowed(st: Staging, f: Flow, model: str) -> bool:
    svc = st.services[f.svc] if f.svc else None
    dst = f.dst
    if svc is not None and f.svc in SERVICE_BACKENDS:
        dst = SERVICE_BACKENDS[f.svc]
    if svc is not None and isinstance(dst, Pod):
        assert _matches({"matchLabels": svc.selector}, dst.label_map), f"{f.svc} doesn't select {dst.name}"
    port_at_dst = _target_number(svc, next(x for x in svc.ports if x[0] == f.port and x[2] == f.proto), dst) if svc else f.port
    return (egress_ok(st, f.src, dst, f.port, svc, f.proto, model)
            and ingress_ok(st, f.src, dst, port_at_dst, f.proto))


API_POL, CTRL_POL = "cp-control-plane-api", "cp-control-plane-controller"
SB_POL, DBT_POL = "cp-control-plane-sandbox", "cp-control-plane-sandbox-dbt"

# ---- the flow table -----------------------------------------------------------------------------------
FLOWS = [
    # The public edge.
    Flow("CloudFront -> ALB -> API pods", ALB, API, 8080, True, (API_POL,), note="ALB target-type ip; source: the ALB's VPC address"),
    Flow("ALB health check -> API /healthz", ALB, API, 8080, True, (API_POL,)),
    Flow("NLB health check -> pooler", NLB, POOLER, 5432, True, ("engine-pooler",)),
    Flow("client (public address kept) -> NLB -> pooler", CLIENT, POOLER, 5432, True, ("engine-pooler",),
         note="the allow-list is the NLB's security group and pg_hba, not the policy"),
    Flow("client -> NLB -> read pooler", CLIENT, POOLER_READ, 5432, True, ("engine-pooler",)),
    Flow("tour / isolation canary via the NLB (NAT address) -> pooler", NAT, POOLER, 5432, True, ("engine-pooler",)),
    Flow("NLB health check -> cache proxy", NLB, PROXY, 6380, True, ("cache-proxy",)),
    Flow("client (public address kept) -> NLB -> cache proxy", CLIENT, PROXY, 6380, True, ("cache-proxy",)),
    # The control plane's own dependencies.
    Flow("API -> RDS store", API, RDS, 5432, True, (API_POL,)),
    Flow("API -> the peered region's store (Tier 0, VPC peering)", API, PEER_RDS, 5432, True, (API_POL,)),
    Flow("API -> ElastiCache Valkey (shared limits)", API, ELASTICACHE, 6379, True, (API_POL,)),
    Flow("API -> STS (IRSA)", API, STS, 443, True, (API_POL,)),
    Flow("API -> S3", API, S3, 443, True, (API_POL,)),
    Flow("API -> the internet (assistant, webhooks, GitHub)", API, INTERNET, 443, True, (API_POL,)),
    Flow("API -> kube-dns", API, COREDNS, 53, True, (API_POL,), svc="kube-system/kube-dns", proto="UDP"),
    Flow("API -> engine-rw", API, ENGINE_PRIMARY, 5432, True, (API_POL, "engine"), svc="cp/engine-rw"),
    Flow("API -> analytics workers", API, ANALYTICS, 8090, True, (API_POL, SB_POL), svc="cp/cp-control-plane-sandbox"),
    Flow("API -> mail relay", API, POSTFIX, 587, True, (API_POL, "cp-mail"), svc="cp/cp-mail"),
    Flow("API -> Prometheus (alerts-check)", API, PROMETHEUS, 9090, True, (API_POL, "monitoring-ingress"), svc="cp-monitoring/prometheus"),
    Flow("API -> Strata Cache", API, CACHE, 6379, True, (API_POL, "strata-cache"), svc="cp-cache/strata-cache"),
    Flow("API -> the test tenant's Vault", API, VAULT, 8200, True, (API_POL,), svc="cp-testing/vault"),
    Flow("API -> the Kubernetes API", API, EKS_API, 443, True, (API_POL,), svc="default/kubernetes"),
    Flow("controller -> engine-rw", CONTROLLER, ENGINE_PRIMARY, 5432, True, (CTRL_POL, "engine"), svc="cp/engine-rw"),
    Flow("controller -> dbt workers", CONTROLLER, DBT, 8090, True, (CTRL_POL, DBT_POL), svc="cp/cp-control-plane-sandbox-dbt"),
    Flow("controller -> Strata Cache (ACLs)", CONTROLLER, CACHE, 6379, True, (CTRL_POL, "strata-cache"), svc="cp-cache/strata-cache"),
    Flow("controller -> the Kubernetes API (poolers' allow-lists)", CONTROLLER, EKS_API, 443, True, (CTRL_POL,), svc="default/kubernetes"),
    Flow("controller -> RDS store", CONTROLLER, RDS, 5432, True, (CTRL_POL,)),
    Flow("controller -> S3 / STS (pipelines, IRSA)", CONTROLLER, STS, 443, True, (CTRL_POL,)),
    Flow("migration job -> RDS store", MIGRATE, RDS, 5432, True, ()),
    # The sandbox workers: dbt reaches DNS and the engine (through engine-rw: the VPC CNI's ClusterIP).
    Flow("dbt worker -> kube-dns (UDP)", DBT, COREDNS, 53, True, (DBT_POL,), svc="kube-system/kube-dns", proto="UDP"),
    Flow("dbt worker -> kube-dns (TCP)", DBT, COREDNS, 53, True, (DBT_POL,), svc="kube-system/kube-dns"),
    Flow("dbt worker -> engine-rw (dbt's bridge)", DBT, ENGINE_PRIMARY, 5432, True, (DBT_POL, "engine"), svc="cp/engine-rw"),
    # The engine: inside the region; across regions only through S3 (externalClusters: barmanObjectStore).
    Flow("engine replica -> engine-rw (streaming replication)", ENGINE_REPLICA, ENGINE_PRIMARY, 5432, True, ("engine",), svc="cp/engine-rw"),
    Flow("engine primary -> replica (pg_rewind)", ENGINE_PRIMARY, ENGINE_REPLICA, 5432, True, ("engine",)),
    Flow("engine join/backup job -> engine-rw", ENGINE_JOB, ENGINE_PRIMARY, 5432, True, ("engine",), svc="cp/engine-rw"),
    Flow("engine -> S3 (WAL archive; the standby restores the writer's)", ENGINE_PRIMARY, S3, 443, True, ()),
    Flow("engine -> STS (IRSA)", ENGINE_PRIMARY, STS, 443, True, ()),
    Flow("CloudNativePG operator -> instance status port", OPERATOR, ENGINE_PRIMARY, 8000, True, ("engine",)),
    Flow("CloudNativePG operator -> instance Postgres", OPERATOR, ENGINE_PRIMARY, 5432, True, ("engine",)),
    Flow("pooler -> engine-rw", POOLER, ENGINE_PRIMARY, 5432, True, ("engine",), svc="cp/engine-rw"),
    Flow("read pooler -> engine-ro", POOLER_READ, ENGINE_REPLICA, 5432, True, ("engine",), svc="cp/engine-ro"),
    Flow("restore drill job -> engine-rw (canary)", DRILL_JOB, ENGINE_PRIMARY, 5432, True, ("engine",), svc="cp/engine-rw"),
    Flow("restore drill job -> the Kubernetes API", DRILL_JOB, EKS_API, 443, True, (), svc="default/kubernetes"),
    Flow("restore drill's cluster -> S3 (restore)", DRILL_ENGINE, S3, 443, True, ()),
    Flow("tour job -> engine-rw (the test tenant's database)", TOUR, ENGINE_PRIMARY, 5432, True, ("engine",), svc="cp/engine-rw"),
    Flow("tour job -> API", TOUR, API, 8080, True, (API_POL,), svc="cp/cp-control-plane"),
    Flow("uptime canary -> API", CANARY, API, 8080, True, (API_POL,), svc="cp/cp-control-plane"),
    Flow("isolation canary -> API", ISOLATION_CANARY, API, 8080, True, (API_POL,), svc="cp/cp-control-plane"),
    Flow("datasets job -> S3", DATASETS, S3, 443, True, ()),
    # Strata Cache.
    Flow("cache proxy -> strata-cache", PROXY, CACHE, 6379, True, ("cache-proxy", "strata-cache"), svc="cp-cache/strata-cache"),
    Flow("cache proxy -> kube-dns", PROXY, COREDNS, 53, True, ("cache-proxy",), svc="kube-system/kube-dns", proto="UDP"),
    # Monitoring.
    Flow("Prometheus -> cp-api /metrics", PROMETHEUS, API, 8080, True, (API_POL,), svc="cp/cp-control-plane"),
    Flow("Prometheus -> analytics workers /metrics", PROMETHEUS, ANALYTICS, 8090, True, (SB_POL,)),
    Flow("Prometheus -> dbt workers /metrics", PROMETHEUS, DBT, 8090, True, (DBT_POL,)),
    Flow("Prometheus -> engine metrics", PROMETHEUS, ENGINE_REPLICA, 9187, True, ("engine",)),
    Flow("Prometheus -> cache exporter", PROMETHEUS, CACHE, 9121, True, ("strata-cache",)),
    Flow("Prometheus -> pooler metrics", PROMETHEUS, POOLER, 9127, True, ("engine-pooler",)),
    Flow("Prometheus -> kube-state-metrics", PROMETHEUS, KSM, 8080, True, ("kube-state-metrics-ingress",), svc="cp-monitoring/kube-state-metrics"),
    Flow("Prometheus -> Alertmanager", PROMETHEUS, ALERTMANAGER, 9093, True, ("monitoring-ingress",), svc="cp-monitoring/alertmanager"),
    Flow("Alertmanager -> Slack / webhooks", ALERTMANAGER, INTERNET, 443, True, ()),
    # Mail.
    Flow("Postfix -> kube-dns", POSTFIX, COREDNS, 53, True, ("cp-mail",), svc="kube-system/kube-dns", proto="UDP"),
    Flow("Postfix -> SES (relay, 587)", POSTFIX, SES, 587, True, ("cp-mail",)),
    # Operators and add-ons: none of our policies select them.
    Flow("External Secrets Operator -> Secrets Manager", ESO, SECRETS_MANAGER, 443, True, ()),
    Flow("External Secrets Operator -> STS (IRSA)", ESO, STS, 443, True, ()),
    Flow("Kyverno -> Sigstore TUF, Rekor, ECR", KYVERNO, SIGSTORE, 443, True, ()),
    Flow("the API server -> Kyverno's webhook", EKS_API, KYVERNO, 9443, True, ()),
    Flow("the API server -> CloudNativePG's webhook", EKS_API, OPERATOR, 9443, True, ()),
    Flow("the API server -> the LB controller's webhook", EKS_API, LBC, 9443, True, ()),
    Flow("the API server -> metrics-server", EKS_API, METRICS_SERVER, 10250, True, ()),
    Flow("gVisor installer -> storage.googleapis.com", GVISOR, GCS, 443, True, ()),
    Flow("CoreDNS -> the VPC resolver", COREDNS, VPC_DNS, 53, True, (), proto="UDP"),
    # Kubelet probes come from the node, which the agent always admits.
    Flow("kubelet -> sandbox worker readiness", NODE, ANALYTICS, 8090, True, (SB_POL,), note="agent: the node's address"),
    Flow("kubelet -> kube-state-metrics readiness", NODE, KSM, 8081, True, ("kube-state-metrics-ingress",)),
    Flow("kubelet -> Prometheus readiness", NODE, PROMETHEUS, 9090, True, ("monitoring-ingress",)),
    Flow("kubelet -> Postfix readiness", NODE, POSTFIX, 587, True, ("cp-mail",)),
    Flow("kubelet -> strata-cache readiness", NODE, CACHE, 6379, True, ("strata-cache",)),
    Flow("kubelet -> capacity API readiness", NODE, CAP_API, 8080, True, ("cp-capacity",)),
    # The capacity test's namespace.
    Flow("capacity load -> capacity API", CAP_LOAD, CAP_API, 8080, True, ("cp-capacity",), svc="cp-capacity/cp-cap-api"),
    Flow("capacity API -> RDS store", CAP_API, RDS, 5432, True, ("cp-capacity",)),
    Flow("capacity API -> kube-dns", CAP_API, COREDNS, 53, True, ("cp-capacity",), svc="kube-system/kube-dns", proto="UDP"),

    # ---- isolation: what must stay refused --------------------------------------------------------
    Flow("API -> the node's metadata service", API, IMDS, 80, False, (API_POL,)),
    Flow("controller -> the node's metadata service", CONTROLLER, IMDS, 80, False, (CTRL_POL,)),
    Flow("capacity API -> the node's metadata service", CAP_API, IMDS, 80, False, ("cp-capacity",)),
    Flow("nothing outside the namespace -> capacity API", API, CAP_API, 8080, False, (API_POL, "cp-capacity"), svc="cp-capacity/cp-cap-api"),
    Flow("analytics worker -> the metadata service", ANALYTICS, IMDS, 80, False, (SB_POL,)),
    Flow("analytics worker -> kube-dns", ANALYTICS, COREDNS, 53, False, (SB_POL,), svc="kube-system/kube-dns", proto="UDP"),
    Flow("analytics worker -> API", ANALYTICS, API, 8080, False, (SB_POL, API_POL), svc="cp/cp-control-plane"),
    Flow("analytics worker -> the Kubernetes API", ANALYTICS, EKS_API, 443, False, (SB_POL,), svc="default/kubernetes"),
    Flow("analytics worker -> engine-rw", ANALYTICS, ENGINE_PRIMARY, 5432, False, (SB_POL, "engine"), svc="cp/engine-rw"),
    Flow("analytics worker -> ElastiCache", ANALYTICS, ELASTICACHE, 6379, False, (SB_POL,)),
    Flow("analytics worker -> RDS", ANALYTICS, RDS, 5432, False, (SB_POL,)),
    Flow("analytics worker -> S3", ANALYTICS, S3, 443, False, (SB_POL,)),
    Flow("analytics worker -> pooler", ANALYTICS, POOLER, 5432, False, (SB_POL, "engine-pooler"), svc="cp/engine-pooler-tx"),
    Flow("dbt worker -> the metadata service", DBT, IMDS, 80, False, (DBT_POL,)),
    Flow("dbt worker -> API", DBT, API, 8080, False, (DBT_POL, API_POL), svc="cp/cp-control-plane"),
    Flow("dbt worker -> the Kubernetes API", DBT, EKS_API, 443, False, (DBT_POL,), svc="default/kubernetes"),
    Flow("dbt worker -> ElastiCache", DBT, ELASTICACHE, 6379, False, (DBT_POL,)),
    Flow("dbt worker -> RDS", DBT, RDS, 5432, False, (DBT_POL,)),
    Flow("dbt worker -> the peered region's store", DBT, PEER_RDS, 5432, False, (DBT_POL,)),
    Flow("dbt worker -> STS / S3", DBT, STS, 443, False, (DBT_POL,)),
    Flow("dbt worker -> the internet", DBT, INTERNET, 443, False, (DBT_POL,)),
    Flow("dbt worker -> mail relay", DBT, POSTFIX, 587, False, (DBT_POL, "cp-mail"), svc="cp/cp-mail"),
    Flow("dbt worker -> Strata Cache", DBT, CACHE, 6379, False, (DBT_POL, "strata-cache"), svc="cp-cache/strata-cache"),
    Flow("dbt worker -> Prometheus", DBT, PROMETHEUS, 9090, False, (DBT_POL, "monitoring-ingress"), svc="cp-monitoring/prometheus"),
    Flow("dbt worker -> analytics worker", DBT, ANALYTICS, 8090, False, (DBT_POL, SB_POL), svc="cp/cp-control-plane-sandbox"),
    Flow("dbt worker -> engine status port", DBT, ENGINE_PRIMARY, 8000, False, (DBT_POL, "engine")),
    Flow("an unknown pod in cp -> engine-rw", UNKNOWN, ENGINE_PRIMARY, 5432, False, ("engine",), svc="cp/engine-rw"),
    Flow("an unknown pod in cp -> engine-ro", UNKNOWN, ENGINE_REPLICA, 5432, False, ("engine",), svc="cp/engine-ro"),
    Flow("an unknown pod in cp -> analytics workers", UNKNOWN, ANALYTICS, 8090, False, (SB_POL,), svc="cp/cp-control-plane-sandbox"),
    Flow("an unknown pod in cp -> mail relay", UNKNOWN, POSTFIX, 587, False, ("cp-mail",), svc="cp/cp-mail"),
    Flow("an unknown pod in cp -> Strata Cache", UNKNOWN, CACHE, 6379, False, ("strata-cache",), svc="cp-cache/strata-cache"),
    Flow("an unknown pod in cp -> the controller", UNKNOWN, CONTROLLER, 8080, False, (CTRL_POL,)),
    Flow("a pod in another namespace -> engine", FOREIGN, ENGINE_PRIMARY, 5432, False, ("engine",), svc="cp/engine-rw"),
    Flow("a pod in another namespace -> dbt workers", FOREIGN, DBT, 8090, False, (DBT_POL,)),
    Flow("a pod in another namespace -> kube-state-metrics", FOREIGN, KSM, 8080, False, ("kube-state-metrics-ingress",)),
    Flow("a pod in another namespace -> Prometheus", FOREIGN, PROMETHEUS, 9090, False, ("monitoring-ingress",)),
    Flow("a pod in another namespace -> Alertmanager (silences)", FOREIGN, ALERTMANAGER, 9093, False, ("monitoring-ingress",)),
    Flow("a pod in another namespace -> pooler metrics", FOREIGN, POOLER, 9127, True, ("engine-pooler",),
         note="metrics from any namespace, by design (pg_endpoint.py)"),
    Flow("the peered VPC -> engine", PEER_POD, ENGINE_PRIMARY, 5432, False, ("engine",)),
    Flow("the ALB's address -> engine", ALB, ENGINE_PRIMARY, 5432, False, ("engine",)),
    Flow("a client's public address -> engine directly", CLIENT, ENGINE_PRIMARY, 5432, False, ("engine",)),
    Flow("Prometheus -> engine Postgres", PROMETHEUS, ENGINE_PRIMARY, 5432, False, ("engine",)),
    Flow("the restore drill's cluster -> the live engine", DRILL_ENGINE, ENGINE_PRIMARY, 5432, False, ("engine",), svc="cp/engine-rw"),
    Flow("cache proxy -> API", PROXY, API, 8080, False, ("cache-proxy", API_POL), svc="cp/cp-control-plane"),
    Flow("cache proxy -> engine", PROXY, ENGINE_PRIMARY, 5432, False, ("cache-proxy", "engine"), svc="cp/engine-rw"),
    Flow("cache proxy -> the metadata service", PROXY, IMDS, 80, False, ("cache-proxy",)),
    Flow("cache proxy -> the internet", PROXY, INTERNET, 443, False, ("cache-proxy",)),
    Flow("strata-cache (Valkey) -> anything", CACHE, INTERNET, 443, False, ("strata-cache",)),
    Flow("strata-cache (Valkey) -> the metadata service", CACHE, IMDS, 80, False, ("strata-cache",)),
    Flow("Postfix -> API", POSTFIX, API, 8080, False, ("cp-mail", API_POL), svc="cp/cp-control-plane"),
    Flow("Postfix -> the metadata service", POSTFIX, IMDS, 80, False, ("cp-mail",)),
]


@pytest.fixture(scope="module", params=["primary", "standby"])
def st(request) -> Staging:
    return staging(standby=request.param == "standby")


@pytest.mark.parametrize("flow", FLOWS, ids=[f.what for f in FLOWS])
def test_staging_flow(st, flow):
    vpc = allowed(st, flow, "vpc-cni")
    kind = allowed(st, flow, "kind")
    want = "allowed" if flow.allow else "refused"
    assert vpc == flow.allow, f"{flow.what}: {'allowed' if vpc else 'refused'} on EKS (VPC CNI), must be {want}"
    assert kind == flow.allow, f"{flow.what}: {'allowed' if kind else 'refused'} on kind, must be {want}"
    assert deciders(st, flow.src, flow.dst) == set(flow.policies), \
        f"{flow.what}: decided by {sorted(deciders(st, flow.src, flow.dst))}, the table says {sorted(flow.policies)}"


@pytest.mark.parametrize("mode", ["capture", "direct"])
def test_the_other_mail_modes(mode):
    s = staging(mail_mode=mode)
    relay = MAILPIT if mode == "capture" else POSTFIX
    port = 1025 if mode == "capture" else 587
    assert allowed(s, Flow("API -> cp-mail", API, relay, mail.PORT, True, (), svc="cp/cp-mail"), "vpc-cni")
    assert allowed(s, Flow("", API, relay, mail.PORT, True, (), svc="cp/cp-mail"), "kind")
    assert ingress_ok(s, NODE, relay, port)
    assert not allowed(s, Flow("", UNKNOWN, relay, mail.PORT, False, (), svc="cp/cp-mail"), "vpc-cni")
    mx = Addr("a recipient's MX", "198.51.100.25")
    assert egress_ok(s, relay, mx, 25, None) is (mode == "direct")     # Mailpit reaches nothing
    assert not egress_ok(s, relay, SES, 587, None)
    assert not egress_ok(s, relay, IMDS, 80, None)


# ---- what the VPC CNI's agent can't do, kept out --------------------------------------------------------

def test_every_network_policy_source_is_modelled():
    """A new policy (or a new place that writes one) must join INVENTORY and the flow table."""
    found = set()
    for path in list((ROOT / "deploy").rglob("*")):
        if path.suffix not in (".yaml", ".yml", ".py", ".sh", ".tpl") or not path.is_file():
            continue
        text = path.read_text(errors="ignore")
        if re.search(r'^kind: NetworkPolicy|"kind": "NetworkPolicy"', text, re.M):
            found.add(str(path.relative_to(ROOT)))
    assert found == set(INVENTORY), f"unmodelled NetworkPolicy sources: {sorted(found - set(INVENTORY))}; " \
                                    f"gone: {sorted(set(INVENTORY) - found)}"


def test_every_staging_policy_is_in_the_flow_table(st):
    """Each policy staging applies decides at least one flow in the table."""
    used = {n for f in FLOWS for n in f.policies}
    names = {p["metadata"]["name"] for p in st.policies}
    assert names <= used, f"policies with no flow in the table: {sorted(names - used)}"


def test_no_ipv6_block_on_staging_ipv4_clusters(st):
    """The agent can't write an IPv6 prefix into an IPv4 cluster's maps: every new pod a policy
    with one selects fails to start (FailedCreatePodSandbox, the API and controller once)."""
    for p in st.policies:
        blocks = [peer["ipBlock"] for side in ("ingress", "egress") for r in p["spec"].get(side) or []
                  for peer in (r.get("from") or r.get("to") or []) if "ipBlock" in peer]
        for b in blocks:
            for c in [b["cidr"], *(b.get("except") or [])]:
                assert ipaddress.ip_network(c).version == 4, f"{p['metadata']['name']}: {c}"


def test_policy_ports_are_numbers(st):
    """Named ports in a policy depend on the agent resolving them per pod: numbers only."""
    for p in st.policies:
        for side in ("ingress", "egress"):
            for r in p["spec"].get(side) or []:
                for port in r.get("ports") or []:
                    assert isinstance(port.get("port"), int), f"{p['metadata']['name']}: {port}"
                    assert "endPort" not in port, p["metadata"]["name"]


def test_restricted_egress_reaches_services_through_numeric_target_ports(st):
    """Where a pod with an egress policy dials a Service, the VPC CNI matches the ClusterIP only via
    a numeric targetPort equal to the rule's port. Every such flow in the table passes through one."""
    for f in FLOWS:
        if not f.svc or not f.allow or not isinstance(f.src, Pod) or not _selecting(st.policies, f.src, "Egress"):
            continue
        svc = st.services[f.svc]
        sp = next(x for x in svc.ports if x[0] == f.port and x[2] == f.proto)
        egress_rules = [r for p in _selecting(st.policies, f.src, "Egress") for r in p["spec"].get("egress") or []]
        if all(not r.get("ports") for r in egress_rules if r.get("to")):
            continue   # the API's and controller's: every port to every pod (and 0.0.0.0/0)
        assert isinstance(sp[1], int), f"{f.what}: {f.svc}'s targetPort {sp[1]!r} is a name"


def test_engine_policy_admits_the_platform_and_nothing_tenant_controlled(st):
    eng = next(p for p in st.policies if p["metadata"]["name"] == "engine")
    peers = [peer for r in eng["spec"]["ingress"] if r.get("from") for peer in r["from"]]
    assert all("ipBlock" not in peer for peer in peers), "an ipBlock on the engine would admit VPC (pod) addresses"
    analytics_admitted = [peer for peer in peers if _peer_pod(peer, "cp", ANALYTICS)]
    assert not analytics_admitted


# ---- Terraform, deploy.sh, README, CI --------------------------------------------------------------------

def test_terraform_turns_enforcement_off_again_explicitly():
    """configuration_values null for false left the add-on's last configuration (enforcement) in
    place on a rollback: the value is always sent."""
    tf = (AWS / "terraform/modules/region/main.tf").read_text()
    m = re.search(r"vpc-cni = \{(.*?)\n    \}", tf, re.S)
    assert m, "the vpc-cni add-on"
    body = m.group(1)
    assert 'enableNetworkPolicy = var.enable_network_policy ? "true" : "false"' in body
    assert ": null" not in body
    variables = (AWS / "terraform/modules/region/variables.tf").read_text()
    assert re.search(r'variable "enable_network_policy" \{.*?default\s+= false', variables, re.S)
    staging_vars = (AWS / "terraform/staging/variables.tf").read_text()
    assert re.search(r'variable "enable_network_policy" \{.*?default\s+= false', staging_vars, re.S)


def test_deploy_sh_has_netpol_check_for_both_regions():
    sh = (AWS / "deploy.sh").read_text()
    assert re.search(r'^  netpol-check\) netpol_check "\$\{arg:-primary\}" ;;$', sh, re.M)
    body = re.search(r"^netpol_check\(\) \{.*?^\}\n", sh, re.S | re.M).group(0)
    for what in ("netpol_enforced", "np_load_balancers", "np_nlb_sources", "netpol_check.py\" engine",
                 "pg_stat_replication", "prometheus", "external_secrets_refresh", "sandbox_check",
                 "np_probe_pod", "imds=169.254.169.254:80:deny", "policy-endpoints", "not-ready",
                 "np_cronjob_run canary", "--dry-run=server"):
        assert what in body, what
    assert "primary|recovery) ;;" in body
    # The usage text the script prints includes the new command.
    usage = re.search(r"sed -n '2,(\d+)p' \"\$0\"", sh)
    header = sh.splitlines()[1:int(usage.group(1))]
    assert any("deploy.sh netpol-check [primary|recovery]" in ln for ln in header)


def test_readme_turning_on_enforcement_step_by_step():
    readme = (AWS / "README.md").read_text()
    m = re.search(r"^## Turning on NetworkPolicy enforcement\n(.*?)(?=^## )", readme, re.S | re.M)
    assert m, "the README section"
    s = m.group(1)
    for what in ("enable_network_policy = true", "terraform plan", "terraform apply",
                 "deploy/aws/deploy.sh netpol-check primary", "deploy/aws/deploy.sh netpol-check recovery",
                 "enable_network_policy = false", "http_put_response_hop_limit", "http_tokens",
                 "vpc-cni", "Rollback"):
        assert what in s, what


def test_ci_runs_this_test_with_helm():
    wf = (ROOT / ".github/workflows/test.yml").read_text()
    infra = re.search(r"^  infra:\n(.*?)(?=^  [a-z-]+:\n)", wf, re.S | re.M).group(1)
    assert "CP_NETPOL_REQUIRE_HELM=1" in infra and "tests/test_netpol_staging_flows.py" in infra
    assert infra.index("azure/setup-helm") < infra.index("tests/test_netpol_staging_flows.py")


# ---- netpol-check's helpers ---------------------------------------------------------------------------

def test_probe_reports_allowed_and_refused_without_printing_env_values(monkeypatch):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    threading.Thread(target=lambda: [srv.accept() for _ in range(3)], daemon=True).start()
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    dead = closed.getsockname()[1]
    closed.close()
    monkeypatch.setenv("CP_TEST_DB_URL", f"postgresql://user:s3cret@127.0.0.1:{port}/db")
    out = netpol_probe.probe([f"up=127.0.0.1:{port}:allow", f"down=127.0.0.1:{dead}:deny",
                              "db=env:CP_TEST_DB_URL:allow", "unset=env:CP_TEST_NOT_SET:allow",
                              f"wrong=127.0.0.1:{port}:deny"], timeout=2)
    by = {r["name"]: r for r in out["results"]}
    assert by["up"]["ok"] and by["down"]["ok"] and by["db"]["ok"] and by["unset"]["reached"] is None
    assert not by["wrong"]["ok"] and not out["passed"]
    assert "s3cret" not in json.dumps(out)
    code, lines = netpol_check.show("NETPOL-PROBE " + json.dumps(out))
    assert code == 2 and any("wrong" in ln and "WRONG" in ln for ln in lines)
    assert netpol_check.show("error: pod not found")[0] == 4
    srv.close()


def test_nlb_sources():
    svc = {"spec": {"loadBalancerSourceRanges": ["203.0.113.0/24"]},
           "status": {"loadBalancer": {"ingress": [{"hostname": "nlb-1.elb.amazonaws.com"}]}}}
    lbs = {"LoadBalancers": [{"DNSName": "nlb-1.elb.amazonaws.com", "SecurityGroups": ["sg-1"]}]}
    sgs = {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "203.0.113.0/24"}]}]}]}
    assert netpol_check.nlb_sources({"service": svc, "lbs": lbs, "sgs": sgs}, 5432, ["203.0.113.0/24"])[0]
    assert not netpol_check.nlb_sources({"service": svc, "lbs": lbs, "sgs": sgs}, 5432, [])[0]
    wide = {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}
    assert not netpol_check.nlb_sources({"service": svc, "lbs": lbs, "sgs": wide}, 5432, ["203.0.113.0/24"])[0]
    open_svc = {"spec": {}, "status": svc["status"]}
    no_sg = {"LoadBalancers": [{"DNSName": "nlb-1.elb.amazonaws.com"}]}
    assert netpol_check.nlb_sources({"service": open_svc, "lbs": no_sg, "sgs": {}}, 5432, [])[0]


def test_target_health_pods_ready_and_policy_endpoints():
    groups = [{"name": "cp/cp-control-plane", "health": {"TargetHealthDescriptions": [
        {"TargetHealth": {"State": "healthy"}}, {"TargetHealth": {"State": "unhealthy", "Reason": "Target.Timeout"}}]}},
        {"name": "cp/engine-pooler-tx", "health": {"TargetHealthDescriptions": [{"TargetHealth": {"State": "healthy"}}]}}]
    bad, healthy = netpol_check.unhealthy_targets(groups)
    assert healthy == 2 and len(bad) == 1 and "Target.Timeout" in bad[0]
    pods = {"items": [
        {"metadata": {"namespace": "cp", "name": "a"}, "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}},
        {"metadata": {"namespace": "cp", "name": "b"}, "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "False"}],
                                                                  "containerStatuses": [{"name": "sandbox", "ready": False}]}},
        {"metadata": {"namespace": "cp", "name": "job"}, "status": {"phase": "Succeeded"}},
        {"metadata": {"namespace": "elsewhere", "name": "c"}, "status": {"phase": "Running"}}]}
    assert netpol_check.not_ready(pods, ["cp"]) == ["cp/b: not ready (sandbox)"]
    pols = {"items": [{"metadata": {"namespace": "cp", "name": "engine"}}, {"metadata": {"namespace": "cp", "name": "cp-mail"}}]}
    eps = {"items": [{"metadata": {"namespace": "cp", "name": "engine-x1"}, "spec": {"policyRef": {"name": "engine"}}}]}
    assert netpol_check.missing_policy_endpoints(pols, eps, ["cp"]) == ["cp/cp-mail"]
    tgbs = {"items": [{"metadata": {"namespace": "cp"}, "spec": {"serviceRef": {"name": "cp-control-plane"}, "targetGroupARN": "arn:1"}},
                      {"metadata": {"namespace": "cp-cache"}, "spec": {"serviceRef": {"name": "cache-proxy"}, "targetGroupARN": "arn:2"}}]}
    assert netpol_check.target_group_bindings(tgbs) == ["alb-api cp/cp-control-plane arn:1", "nlb-cache cp-cache/cache-proxy arn:2"]


def test_engine_status():
    c = {"spec": {"instances": 3}, "status": {"phase": "Cluster in healthy state", "readyInstances": 3,
         "conditions": [{"type": "Ready", "status": "True"}, {"type": "ContinuousArchiving", "status": "True"}],
         "instancesReportedState": {"engine-1": {}, "engine-2": {}, "engine-3": {}}}}
    assert netpol_check.engine(c, "writer")[0]
    c["status"]["conditions"][1]["status"] = "False"
    assert not netpol_check.engine(c, "writer")[0] and netpol_check.engine(c, "standby")[0]
    c["status"]["instancesReportedState"].pop("engine-3")
    assert not netpol_check.engine(c, "standby")[0]


def _np_shell(script: str) -> subprocess.CompletedProcess:
    sh = (AWS / "deploy.sh").read_text()
    funcs = "\n".join(re.search(rf"^{n}\(\) {{.*?^}}\n", sh, re.S | re.M).group(0)
                      for n in ("np_result", "np_isolation", "np_judge"))
    prelude = f'HERE="{AWS}"\nNP_FAILED=(); NP_OPEN=()\n'
    return subprocess.run(["bash", "-c", "set -euo pipefail\n" + prelude + funcs + "\n" + script],
                          capture_output=True, text=True, timeout=60)


def test_netpol_check_tells_broken_flows_from_open_isolation():
    """Before enforcement an isolation probe that answers is OPEN (expected); after, a FAIL. A flow
    that must work and doesn't is a FAIL either way, and so is a probe that gave no result."""
    def res(*rows):
        return "NETPOL-PROBE " + json.dumps({"results": [
            {"name": n, "target": t, "want": w, "reached": r, "ok": r == (w == "allow")} for n, t, w, r in rows]})
    ok = res(("engine", "engine-rw:5432", "allow", True), ("imds", "169.254.169.254:80", "deny", False))
    leak = res(("engine", "engine-rw:5432", "allow", True), ("imds", "169.254.169.254:80", "deny", True))
    broken = res(("engine", "engine-rw:5432", "allow", False))
    r = _np_shell(f"""
NP_ENFORCED=0
np_judge ok '{ok}'
np_judge leak-before '{leak}'
NP_ENFORCED=1
np_judge leak-after '{leak}'
np_judge broken '{broken}'
np_judge nothing 'error: unable to upgrade connection'
echo "failed=${{NP_FAILED[*]}} open=${{NP_OPEN[*]}}"
""")
    assert r.returncode == 0, r.stderr
    assert "failed=leak-after broken nothing open=leak-before" in r.stdout, r.stdout
    assert re.search(r"PASS.*ok:", r.stdout) and re.search(r"OPEN.*leak-before", r.stdout)


# ---- the table, for people ----------------------------------------------------------------------------

def _name(x) -> str:
    return x.name if isinstance(x, (Pod, Addr)) else str(x)


def table(st: Staging) -> str:
    rows = ["| flow | port | via | policies | EKS | kind | expected |", "|---|---|---|---|---|---|---|"]
    for f in FLOWS:
        vpc, kind = allowed(st, f, "vpc-cni"), allowed(st, f, "kind")
        rows.append(f"| {f.what} | {f.port}/{f.proto} | {f.svc or '-'} | {', '.join(f.policies) or '(none)'} | "
                    f"{'allow' if vpc else 'deny'} | {'allow' if kind else 'deny'} | {'allow' if f.allow else 'deny'} |")
    return "\n".join(rows)


if __name__ == "__main__":
    print(table(staging()))
    sys.exit(0)
