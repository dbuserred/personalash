"""deploy.sh node-swap: the judgements, over kubectl's JSON (deploy/aws/README.md, "EFS and the
metadata service", phase 2).

Two managed node groups run side by side for a while: `default` (the old nodes, metadata hop limit 2)
and `hardened` (hop limit 1). node-swap moves every pod from the old nodes to the new ones, one node
at a time, and this module decides what it may do:

    python3 node_swap.py plan  < {"nodes": <kubectl get nodes -o json>, "pods": <kubectl get pods -A -o json>,
                                  "primary": "<the engine's current primary pod>"}
        -> JSON {"old": [...], "new": [...], "order": [...], "problems": [...]}; exit 1 with problems
    python3 node_swap.py target < the same input, with "draining": "<node>"
        -> the engine instance to switch the primary to: a ready one on a new node (exit 1 if none)

Nothing here calls kubectl or changes anything.
"""
from __future__ import annotations

import json
import sys

OLD_GROUP = "default"
NEW_GROUP = "hardened"
GROUP_LABEL = "eks.amazonaws.com/nodegroup"
ZONE_LABEL = "topology.kubernetes.io/zone"
ENGINE_LABEL = "cnpg.io/cluster"      # the engine's pods: cnpg.io/cluster=engine
ENGINE = "engine"


def _group(node: dict) -> str | None:
    """The managed node group a node belongs to: EKS names it <key>-<suffix>; None if unknown."""
    name = (node.get("metadata", {}).get("labels") or {}).get(GROUP_LABEL, "")
    for key in (NEW_GROUP, OLD_GROUP):
        if name == key or name.startswith(key + "-"):
            return key
    return None


def _ready(node: dict) -> bool:
    for c in node.get("status", {}).get("conditions") or []:
        if c.get("type") == "Ready":
            return c.get("status") == "True"
    return False


def _pod_ready(pod: dict) -> bool:
    for c in pod.get("status", {}).get("conditions") or []:
        if c.get("type") == "Ready":
            return c.get("status") == "True"
    return False


def _engine_pods(pods: list[dict]) -> list[dict]:
    return [p for p in pods if (p.get("metadata", {}).get("labels") or {}).get(ENGINE_LABEL) == ENGINE
            and not (p.get("metadata", {}).get("labels") or {}).get("cnpg.io/jobRole")]


def plan(data: dict) -> dict:
    nodes = data["nodes"]["items"]
    pods = data["pods"]["items"]
    primary = data.get("primary") or ""
    old = sorted(n["metadata"]["name"] for n in nodes if _group(n) == OLD_GROUP)
    new_nodes = [n for n in nodes if _group(n) == NEW_GROUP]
    new = sorted(n["metadata"]["name"] for n in new_nodes)
    problems: list[str] = []
    unknown = sorted(n["metadata"]["name"] for n in nodes if _group(n) is None)
    if unknown:
        problems.append("nodes in neither group (" + ", ".join(unknown) + "): node-swap knows only the "
                        f"'{OLD_GROUP}' and '{NEW_GROUP}' node groups")
    not_ready = sorted(n["metadata"]["name"] for n in new_nodes if not _ready(n))
    if len(new) < 3 or not_ready:
        problems.append(f"the '{NEW_GROUP}' group needs 3 ready nodes; it has {len(new) - len(not_ready)} ready"
                        + (f" ({', '.join(not_ready)} not ready)" if not_ready else "")
                        + ": apply the Terraform first (legacy_node_group stays true) and wait for its nodes")
    # A pod with an EBS volume (the engine, the cache) can only run in its volume's zone: every zone an
    # old node is in needs a new node.
    zone = {n["metadata"]["name"]: (n["metadata"].get("labels") or {}).get(ZONE_LABEL, "?") for n in nodes}
    missing = sorted({zone[o] for o in old} - {zone[n] for n in new})
    if missing:
        problems.append("no new node in " + ", ".join(missing) + ": the pods with EBS volumes there could not move")
    host = {p["metadata"]["name"]: p.get("spec", {}).get("nodeName") for p in pods}
    primary_node = host.get(primary)
    # The engine's primary goes last: by then its replicas run on new nodes, and the switchover target
    # is one of them. The other old nodes in name order.
    order = [o for o in old if o != primary_node] + ([primary_node] if primary_node in old else [])
    return {"old": old, "new": new, "order": order, "primary_node": primary_node, "problems": problems}


def target(data: dict) -> str | None:
    """A ready engine instance on a new node, not on the node being drained: the switchover target."""
    nodes = {n["metadata"]["name"]: n for n in data["nodes"]["items"]}
    draining = data.get("draining")
    primary = data.get("primary")
    for p in sorted(_engine_pods(data["pods"]["items"]), key=lambda p: p["metadata"]["name"]):
        name, node = p["metadata"]["name"], p.get("spec", {}).get("nodeName")
        if name == primary or node == draining or node not in nodes:
            continue
        if _group(nodes[node]) == NEW_GROUP and _ready(nodes[node]) and _pod_ready(p):
            return name
    return None


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ("plan", "target"):
        print(__doc__, file=sys.stderr)
        return 2
    data = json.load(sys.stdin)
    if argv[1] == "plan":
        out = plan(data)
        print(json.dumps(out))
        return 1 if out["problems"] else 0
    t = target(data)
    if not t:
        return 1
    print(t)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
