"""deploy.sh phase2: is a Terraform plan exactly what this step of phase 2 should change?

    terraform show -json <plan> | python3 phase2_plan.py add-group      (apply 1)
    terraform show -json <plan> | python3 phase2_plan.py remove-group   (apply 2)

Prints the changes, one per line, then OK; or each unexpected change and exits 1, so deploy.sh
phase2 applies nothing; exits 3 when the plan changes nothing (the step is already done). Reads
only (deploy/aws/README.md, "EFS and the metadata service", phase 2).

add-group: in each region only creations: the file system policy and the `hardened` node group's
resources. Nothing about the `default` node group, nothing updated, replaced or destroyed.
remove-group: in each region the `default` node group's resources destroyed, and the file system
policy updated in place (the old group's role leaves it). Nothing created, nothing else changed.
"""
from __future__ import annotations

import json
import sys

REGIONS = ("module.primary", "module.recovery")
NEW = 'module.eks.module.eks_managed_node_group["hardened"].'
OLD = 'module.eks.module.eks_managed_node_group["default"].'
POLICY = "aws_efs_file_system_policy.this"


def _region(address: str) -> str | None:
    for r in REGIONS:
        if address.startswith(r + "."):
            return r
    return None


def check(plan: dict, step: str) -> tuple[list[str], list[str]]:
    """(the changes, the unexpected ones)."""
    changes, bad = [], []
    seen = {r: {"policy": 0, "group": 0} for r in REGIONS}
    for rc in plan.get("resource_changes") or []:
        if rc.get("mode") == "data":
            continue
        actions = rc.get("change", {}).get("actions") or []
        if actions in (["no-op"], ["read"]):
            continue
        address = rc.get("address", "")
        line = f"{'+'.join(actions)}: {address}"
        changes.append(line)
        region = _region(address)
        rest = address[len(region) + 1:] if region else ""
        if step == "add-group":
            if region and actions == ["create"] and rest == POLICY:
                seen[region]["policy"] += 1
            elif region and actions == ["create"] and rest.startswith(NEW):
                seen[region]["group"] += 1
            else:
                bad.append(line)
        else:
            if region and actions == ["update"] and rest == POLICY:
                seen[region]["policy"] += 1
            elif region and actions == ["delete"] and rest.startswith(OLD):
                seen[region]["group"] += 1
            else:
                bad.append(line)
    for r in REGIONS:
        if seen[r]["policy"] != 1:
            bad.append(f"{r}: expected the file system policy {'created' if step == 'add-group' else 'updated'} once, "
                       f"saw {seen[r]['policy']}")
        if not seen[r]["group"]:
            bad.append(f"{r}: expected the {'hardened' if step == 'add-group' else 'default'} node group's resources "
                       f"{'created' if step == 'add-group' else 'destroyed'}, saw none")
    return changes, bad


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ("add-group", "remove-group"):
        print(__doc__, file=sys.stderr)
        return 2
    changes, bad = check(json.load(sys.stdin), argv[1])
    if not changes:
        print("nothing to change: this step is already done")
        return 3
    for c in changes:
        print("  " + c)
    if bad:
        print("unexpected, so nothing is applied:", file=sys.stderr)
        for b in bad:
            print("  - " + b, file=sys.stderr)
        return 1
    print("OK: exactly the changes this step should make")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
