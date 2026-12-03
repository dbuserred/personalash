"""The operator-side half of `deploy.sh netpol-check` (deploy/aws/README.md, "Turning on NetworkPolicy
enforcement"): small judgements over what kubectl and the AWS CLI return, kept here so they are tested
(tests/test_netpol_staging_flows.py). The in-pod probes are k8s/netpol_probe.py.

    python3 netpol_check.py not-ready <ns,...>            < pods.json     -> what isn't ready (exit 1 if any)
    python3 netpol_check.py policy-endpoints <ns,...>     < {"policies": .., "endpoints": ..}
                                                         -> NetworkPolicies the agent has no PolicyEndpoint for
    python3 netpol_check.py target-health                 < [{"name", "arn", "health": describe-target-health}]
    python3 netpol_check.py nlb-sources <port> <cidrs|->  < {"service": .., "lbs": .., "sgs": ..}
    python3 netpol_check.py engine <writer|standby>       < the engine Cluster (CloudNativePG)
    python3 netpol_check.py tgbs                          < TargetGroupBindings -> "<kind> <ns>/<service> <arn>" lines
    python3 netpol_check.py nlb-groups                    < {"service": .., "lbs": ..}  -> the NLB's security groups
    python3 netpol_check.py show                          < k8s/netpol_probe.py's output
                                                         -> exit 0, or 1 (an allowed flow failed) | 2 (a denied one answered)

Each prints one line (and the details under it) and exits 0 when it passes. Nothing secret is read.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone


def _now() -> datetime:
    return datetime.now(timezone.utc)


def not_ready(pods: dict, namespaces: list[str], pending_grace_s: int = 180) -> list[str]:
    """Running pods that aren't Ready, and pods Pending longer than the grace period, in the given
    namespaces. Finished pods (jobs) are not judged here."""
    out = []
    for p in pods.get("items") or []:
        md, st = p.get("metadata") or {}, p.get("status") or {}
        if md.get("namespace") not in namespaces or md.get("deletionTimestamp"):
            continue
        phase = st.get("phase")
        name = f"{md.get('namespace')}/{md.get('name')}"
        if phase == "Running":
            ready = next((c.get("status") for c in st.get("conditions") or [] if c.get("type") == "Ready"), "False")
            if ready != "True":
                waiting = [cs.get("name") for cs in st.get("containerStatuses") or [] if not cs.get("ready")]
                out.append(f"{name}: not ready ({', '.join(waiting) or 'readiness gates'})")
        elif phase == "Pending":
            started = md.get("creationTimestamp") or ""
            try:
                age = (_now() - datetime.fromisoformat(started.replace("Z", "+00:00"))).total_seconds()
            except ValueError:
                age = pending_grace_s + 1
            if age > pending_grace_s:
                out.append(f"{name}: pending for {int(age)} s")
    return out


def missing_policy_endpoints(policies: dict, endpoints: dict, namespaces: list[str]) -> list[str]:
    """The VPC CNI's network policy controller turns each NetworkPolicy into PolicyEndpoints
    (policyendpoints.networking.k8s.aws) the node agents enforce. One without any is not enforced
    (or not yet: the controller is behind)."""
    have = {((e.get("metadata") or {}).get("namespace"), ((e.get("spec") or {}).get("policyRef") or {}).get("name"))
            for e in endpoints.get("items") or []}
    out = []
    for p in policies.get("items") or []:
        md = p.get("metadata") or {}
        if md.get("namespace") in namespaces and (md.get("namespace"), md.get("name")) not in have:
            out.append(f"{md.get('namespace')}/{md.get('name')}")
    return sorted(out)


def unhealthy_targets(groups: list[dict]) -> tuple[list[str], int]:
    """Target groups whose targets aren't all healthy (or that have none): the load balancer's
    health checks reach a pod only if its NetworkPolicy admits them."""
    bad, healthy = [], 0
    for g in groups:
        states = [((d.get("TargetHealth") or {}).get("State"), (d.get("TargetHealth") or {}).get("Reason"))
                  for d in (g.get("health") or {}).get("TargetHealthDescriptions") or []]
        ok = [s for s, _ in states if s == "healthy"]
        healthy += len(ok)
        if not states:
            bad.append(f"{g.get('name')}: no targets registered")
        elif len(ok) != len(states):
            others = ", ".join(f"{s}{f' ({r})' if r else ''}" for s, r in states if s != "healthy")
            bad.append(f"{g.get('name')}: {len(ok)}/{len(states)} healthy; {others}")
    return bad, healthy


def nlb_sources(doc: dict, port: int, cidrs: list[str]) -> tuple[bool, str]:
    """Who may reach a load balancer is its security group (from the Service's
    loadBalancerSourceRanges), not the pods' NetworkPolicy: the poolers and the cache proxy see the
    client's own address (client IP preservation), so their policies admit any address on their
    port. This checks the Service asks for exactly the deploy config's CIDRs and, when the NLB has
    a security group, that it admits those on the port and nothing else."""
    want = sorted(cidrs) if cidrs else ["0.0.0.0/0"]
    svc = doc.get("service") or {}
    asked = sorted((svc.get("spec") or {}).get("loadBalancerSourceRanges") or []) or ["0.0.0.0/0"]
    if asked != want:
        return False, f"the Service asks for {asked}, the deploy config says {want}"
    lb = _lb_of(doc)
    if lb is None:
        return False, "the Service has no load balancer yet (or AWS doesn't list it)"
    groups = set(lb.get("SecurityGroups") or [])
    if not groups:
        return True, f"{asked} (the NLB has no security group of its own: the ranges are on the nodes')"
    seen = set()
    for sg in (doc.get("sgs") or {}).get("SecurityGroups") or []:
        if sg.get("GroupId") not in groups:
            continue
        for perm in sg.get("IpPermissions") or []:
            proto = perm.get("IpProtocol")
            lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
            if proto not in ("tcp", "-1") or (proto == "tcp" and not lo <= port <= hi):
                continue
            seen.update(r.get("CidrIp") for r in perm.get("IpRanges") or [])
    seen.discard(None)
    if sorted(seen) != want:
        return False, f"the NLB's security group admits {sorted(seen) or 'nothing'} on {port}, expected {want}"
    return True, f"{want} on {port} (the NLB's security group)"


def engine(cluster: dict, role: str) -> tuple[bool, list[str]]:
    """The engine's CloudNativePG Cluster: Ready, every instance ready and reporting to the operator
    (its status port, 8000), and on the writer WAL archiving to S3 working."""
    spec, st = cluster.get("spec") or {}, cluster.get("status") or {}
    lines, ok = [], True
    want = int(spec.get("instances") or 0)
    ready = int(st.get("readyInstances") or 0)
    lines.append(f"phase: {st.get('phase')}; ready instances {ready}/{want}")
    conds = {c.get("type"): c for c in st.get("conditions") or []}
    if (conds.get("Ready") or {}).get("status") != "True" or ready < want:
        ok = False
    reported = st.get("instancesReportedState") or {}
    if len(reported) < want:
        ok = False
        lines.append(f"the operator has the state of {len(reported)} of {want} instances (status port 8000)")
    if role == "writer":
        arch = conds.get("ContinuousArchiving") or {}
        lines.append(f"WAL archiving: {arch.get('status', 'unknown')} {arch.get('reason') or ''}".rstrip())
        if arch and arch.get("status") != "True":
            ok = False
    return ok, lines


def target_group_bindings(tgbs: dict) -> list[str]:
    """The AWS Load Balancer Controller's TargetGroupBindings: which load balancer sends to which
    Service. alb-api: the control plane's Ingress (an ALB, IP targets); nlb-pooler: the Postgres
    endpoint's poolers; nlb-cache: Strata Cache's TLS proxy (NLBs, IP targets, client IP kept)."""
    out = []
    for t in tgbs.get("items") or []:
        ns = (t.get("metadata") or {}).get("namespace", "")
        svc = ((t.get("spec") or {}).get("serviceRef") or {}).get("name", "")
        arn = (t.get("spec") or {}).get("targetGroupARN", "")
        if not arn:
            continue
        kind = ("alb-api" if (ns, svc) == ("cp", "cp-control-plane") else
                "nlb-pooler" if ns == "cp" and svc.startswith("engine-pooler-") else
                "nlb-cache" if (ns, svc) == ("cp-cache", "cache-proxy") else "other")
        out.append(f"{kind} {ns}/{svc} {arn}")
    return sorted(out)


def _lb_of(doc: dict) -> dict | None:
    svc = doc.get("service") or {}
    host = (((svc.get("status") or {}).get("loadBalancer") or {}).get("ingress") or [{}])[0].get("hostname", "")
    return next((b for b in (doc.get("lbs") or {}).get("LoadBalancers") or [] if host and b.get("DNSName") == host), None)


def show(text: str) -> tuple[int, list[str]]:
    """k8s/netpol_probe.py's NETPOL-PROBE line, for people: one line per target. Exit bits: 1 when a
    flow that must work didn't, 2 when one that must not answered, 4 when there is no result."""
    line = next((ln for ln in text.splitlines() if ln.startswith("NETPOL-PROBE ")), "")
    if not line:
        tail = [ln for ln in text.strip().splitlines()][-5:]
        return 4, ["no result from the probe: " + " | ".join(tail)]
    res = json.loads(line[len("NETPOL-PROBE "):])
    code, lines = 0, []
    for r in res["results"]:
        if r.get("reached") is None:
            lines.append(f"{r['name']}: {r.get('note', 'skipped')}")
            continue
        got = "reached" if r["reached"] else "no connection"
        mark = "ok" if r["ok"] else "WRONG"
        lines.append(f"{r['name']} ({r['target']}): {got}, must {'work' if r['want'] == 'allow' else 'be refused'}: {mark}")
        if not r["ok"]:
            code |= 1 if r["want"] == "allow" else 2
    return code, lines


def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else ""
    if cmd == "not-ready":
        bad = not_ready(json.load(sys.stdin), argv[1].split(","))
        print(f"{len(bad)} not ready" if bad else "every pod ready")
        for b in bad:
            print("    " + b)
        return 1 if bad else 0
    if cmd == "policy-endpoints":
        d = json.load(sys.stdin)
        bad = missing_policy_endpoints(d.get("policies") or {}, d.get("endpoints") or {}, argv[1].split(","))
        n = sum(1 for p in (d.get("policies") or {}).get("items") or []
                if (p.get("metadata") or {}).get("namespace") in argv[1].split(","))
        print(f"no PolicyEndpoint for {', '.join(bad)}" if bad else f"all {n} NetworkPolicies are with the agents")
        return 1 if bad else 0
    if cmd == "target-health":
        bad, healthy = unhealthy_targets(json.load(sys.stdin))
        print(f"{healthy} healthy targets" + (f"; {len(bad)} target groups not all healthy" if bad else ""))
        for b in bad:
            print("    " + b)
        return 1 if bad else 0
    if cmd == "nlb-sources":
        cidrs = [c for c in (argv[2] if argv[2] != "-" else "").split(",") if c]
        ok, why = nlb_sources(json.load(sys.stdin), int(argv[1]), cidrs)
        print(why)
        return 0 if ok else 1
    if cmd == "engine":
        ok, lines = engine(json.load(sys.stdin), argv[1])
        print("; ".join(lines))
        return 0 if ok else 1
    if cmd == "tgbs":
        print("\n".join(target_group_bindings(json.load(sys.stdin))))
        return 0
    if cmd == "nlb-groups":
        lb = _lb_of(json.load(sys.stdin))
        print(" ".join((lb or {}).get("SecurityGroups") or []))
        return 0
    if cmd == "show":
        code, lines = show(sys.stdin.read())
        print("\n".join(lines))
        return code
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
