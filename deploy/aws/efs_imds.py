"""The operator-side half of the EFS and metadata-service hardening (deploy/aws/README.md, "EFS and
the metadata service"; BH3-INFRA-4 and the IMDS hop limit in docs/threat-model.md): what deploy.sh
does to the EFS volumes, and what `deploy.sh efs-imds-check` judges over kubectl's and the AWS CLI's
output. Kept here so it is tested (tests/test_efs_imds_hardening.py). The in-pod probe is
k8s/netpol_probe.py's `imds`.

    python3 efs_imds.py pv-patches <opts> <epoch>   < PersistentVolumes -> "<pv> <merge patch>" lines
    python3 efs_imds.py stamp                       < PersistentVolumes -> the newest options stamp ("" if none)
    python3 efs_imds.py storageclass <opts>         < the cp-efs StorageClass
    python3 efs_imds.py mounts <opts>               < {"pvs": .., "pods": ..} -> volumes without the options,
                                                      pods that mounted before their volume got them
    python3 efs_imds.py identities <spec>...        < pods -> each component's AWS identity
        spec: <label>|<namespace>|<k=v[,k=v]>|<want>, want: irsa (its own role, from the pod's
        environment: AWS_ROLE_ARN), irsa=<role ARN> (that role), or report (say which, judge nothing)
    python3 efs_imds.py lb-controller <region> <vpc> < its Deployment -> given its region and VPC?
    python3 efs_imds.py nodes                       < describe-instances' MetadataOptions, as a list
    python3 efs_imds.py imds                        < k8s/netpol_probe.py imds's output
    python3 efs_imds.py fs-policy                   < describe-file-system-policy ({} for none)

Each prints one line (and the details under it) and exits 0 when it passes; `nodes` and `imds` exit
with the state they found (below). Nothing secret is read: pods' environments are scanned for the
name AWS_ROLE_ARN and its value, a role ARN, which is not a credential.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime

EFS_DRIVER = "efs.csi.aws.com"
STAMP = "cp/efs-mount-options-at"   # on a PersistentVolume: when deploy.sh gave it the options (epoch s)

# `nodes`: the instances' hop limits. `imds`: what a pod off the host network saw.
NODES_HOP1, NODES_HOP2, NODES_MIXED, NODES_UNKNOWN = 0, 2, 3, 4
IMDS_UNREACHABLE, IMDS_REACHABLE, IMDS_ERROR = 0, 2, 1


def _opts(csv: str) -> list[str]:
    return [o.strip() for o in csv.split(",") if o.strip()]


def _items(doc: dict) -> list[dict]:
    return list((doc or {}).get("items") or [])


def _ts(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def efs_pvs(pvs: dict) -> list[dict]:
    return [p for p in _items(pvs) if (((p.get("spec") or {}).get("csi") or {}).get("driver") == EFS_DRIVER)]


def missing(have: list[str] | None, want: list[str]) -> list[str]:
    have_l = [h.lower() for h in have or []]
    return [w for w in want if w.lower() not in have_l]


# ---- deploy.sh: the volumes --------------------------------------------------------------------------

def pv_patches(pvs: dict, want: list[str], now: int) -> list[tuple[str, dict]]:
    """A merge patch for every EFS PersistentVolume that lacks one of the options: its options plus
    the missing ones (a list in a merge patch is replaced whole, so the existing ones are kept), and
    the stamp. Volumes that have them all are left alone, so the stamp, and the pods' rollout it
    causes, happens once."""
    out = []
    for p in efs_pvs(pvs):
        have = list((p.get("spec") or {}).get("mountOptions") or [])
        add = missing(have, want)
        if add:
            out.append((p["metadata"]["name"], {"metadata": {"annotations": {STAMP: str(now)}},
                                                "spec": {"mountOptions": have + add}}))
    return out


def stamp(pvs: dict) -> str:
    """The newest stamp on any EFS volume: a pod annotation of the chart's pods, so a new stamp rolls
    them (and each pod mounts again with the options), and the same stamp never does."""
    stamps = [int(s) for p in efs_pvs(pvs)
              if (s := ((p.get("metadata") or {}).get("annotations") or {}).get(STAMP, "")).isdigit()]
    return str(max(stamps)) if stamps else ""


# ---- efs-imds-check: EFS -------------------------------------------------------------------------------

def storageclass(sc: dict, want: list[str]) -> tuple[bool, str]:
    if not sc:
        return False, "no StorageClass cp-efs (deploy the region first)"
    if sc.get("provisioner") != EFS_DRIVER:
        return False, f"cp-efs isn't EFS's ({sc.get('provisioner')})"
    if str((sc.get("parameters") or {}).get("encryptInTransit", "true")).lower() == "false":
        return False, "cp-efs sets encryptInTransit: false"
    lack = missing(sc.get("mountOptions"), want)
    if lack:
        return False, f"cp-efs mounts without {', '.join(lack)} (new volumes would): deploy the region"
    return True, f"cp-efs: new volumes mount with {', '.join(sc.get('mountOptions') or [])}"


def mounts(pvs: dict, pods: dict, want: list[str]) -> tuple[bool, list[str], list[str]]:
    """(ok, problems, notes). A pod's EFS mount is made when it starts, with the options its volume
    had then: a running pod created before its volume got them (the stamp, else the volume's own
    creation) still has its old mount."""
    by_claim, problems, notes = {}, [], []
    for p in efs_pvs(pvs):
        md, spec = p.get("metadata") or {}, p.get("spec") or {}
        lack = missing(spec.get("mountOptions"), want)
        if lack:
            problems.append(f"volume {md.get('name')} mounts without {', '.join(lack)}: deploy the region")
        ref = spec.get("claimRef") or {}
        since = (md.get("annotations") or {}).get(STAMP, "")
        since_ts = int(since) if since.isdigit() else _ts(md.get("creationTimestamp"))
        by_claim[(ref.get("namespace"), ref.get("name"))] = (md.get("name"), not lack, since_ts)
    if not by_claim:
        notes.append("no EFS volumes here")
    users = 0
    for pod in _items(pods):
        md, spec, st = pod.get("metadata") or {}, pod.get("spec") or {}, pod.get("status") or {}
        if st.get("phase") not in ("Running", "Pending") or md.get("deletionTimestamp"):
            continue
        for v in spec.get("volumes") or []:
            claim = (v.get("persistentVolumeClaim") or {}).get("claimName")
            hit = by_claim.get((md.get("namespace"), claim)) if claim else None
            if not hit:
                continue
            users += 1
            pv, has_opts, since_ts = hit
            created = _ts(md.get("creationTimestamp"))
            if has_opts and since_ts is not None and created is not None and created < since_ts:
                problems.append(f"{md.get('namespace')}/{md.get('name')} mounted {pv} before it had the options:"
                                " restart it (kubectl rollout restart, or the next deploy)")
    notes.append(f"{users} pod(s) mount EFS volumes")
    return not problems, problems, notes


def _env_role(pod: dict) -> str:
    for c in ((pod.get("spec") or {}).get("containers") or []):
        for e in c.get("env") or []:
            if e.get("name") == "AWS_ROLE_ARN" and e.get("value"):
                return e["value"]
    return ""


def _selected(pod: dict, ns: str, selector: dict[str, str]) -> bool:
    md = pod.get("metadata") or {}
    labels = md.get("labels") or {}
    return (md.get("namespace") == ns and not md.get("deletionTimestamp")
            and (pod.get("status") or {}).get("phase") in ("Running", "Pending")
            and all(labels.get(k) == v for k, v in selector.items()))


def identities(pods: dict, specs: list[str]) -> tuple[bool, list[str]]:
    """Which AWS identity each component's pods have: their own role (IRSA, AWS_ROLE_ARN in the pod's
    environment, which EKS's webhook adds for an annotated service account) or none, in which case
    the AWS SDK falls back to the node's role through the metadata service. That fallback works off
    the host network only while the hop limit is 2."""
    ok, lines = True, []
    for spec in specs:
        label, ns, sel, want = (spec.split("|") + ["", "", "", ""])[:4]
        selector = dict(kv.split("=", 1) for kv in sel.split(",") if "=" in kv)
        found = [p for p in _items(pods) if _selected(p, ns, selector)]
        if not found:
            if want == "report":
                lines.append(f"{label}: no pods here")
            else:
                ok = False
                lines.append(f"FAIL {label}: no pods ({ns}, {sel})")
            continue
        roles = {_env_role(p) for p in found}
        host = all(((p.get("spec") or {}).get("hostNetwork")) for p in found)
        where = "host network" if host else "pod network"
        names = ", ".join(sorted(r.rsplit("/", 1)[-1] if r else "none (the node's role, through the metadata service)"
                                 for r in roles))
        if want == "report":
            lines.append(f"{label}: {len(found)} pod(s), {where}, role: {names}")
        elif want.startswith("irsa"):
            exp = want.partition("=")[2]
            bad = sorted(p["metadata"]["name"] for p in found
                         if not _env_role(p) or (exp and _env_role(p) != exp))
            if bad:
                ok = False
                lines.append(f"FAIL {label}: {len(bad)} of {len(found)} pod(s) without "
                             f"{'role ' + exp.rsplit('/', 1)[-1] if exp else 'a role of their own'}: {', '.join(bad)}")
            else:
                lines.append(f"{label}: {len(found)} pod(s), {where}, role: {names}")
        else:
            raise SystemExit(f"bad want {want!r}")
    return ok, lines


def lb_controller(deploy: dict, region: str, vpc: str) -> tuple[bool, str]:
    """The load balancer controller looks up its region and VPC in the metadata service unless it is
    given them (--aws-region, --aws-vpc-id; the chart's region and vpcId)."""
    cs = (((deploy.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
    args = [a for c in cs for a in (c.get("args") or [])]
    have = {a.split("=", 1)[0]: a.split("=", 1)[1] for a in args if "=" in a}
    lack = [f"{k}={v}" for k, v in (("--aws-region", region), ("--aws-vpc-id", vpc)) if have.get(k) != v]
    if not cs:
        return False, "no aws-load-balancer-controller Deployment"
    if lack:
        return False, "not given " + ", ".join(lack) + " (deploy the region)"
    return True, f"given --aws-region={region} --aws-vpc-id={vpc}: no metadata lookup"


# ---- efs-imds-check: the metadata service ---------------------------------------------------------------

def nodes(instances: list[dict]) -> tuple[int, str]:
    """describe-instances' MetadataOptions per instance -> the state, and a line."""
    if not instances:
        return NODES_UNKNOWN, "no instances found (or no permission to describe them)"
    seen: dict[tuple, int] = {}
    for i in instances:
        key = (i.get("hop"), i.get("tokens"), i.get("endpoint"))
        seen[key] = seen.get(key, 0) + 1
    line = "; ".join(f"{n} node(s): hop limit {h}, tokens {t}, endpoint {e}"
                     for (h, t, e), n in sorted(seen.items(), key=lambda kv: str(kv[0])))
    hops = {i.get("hop") for i in instances}
    if hops == {1}:
        return NODES_HOP1, line
    if all(isinstance(h, int) and h >= 2 for h in hops):
        return NODES_HOP2, line
    return NODES_MIXED, line


def imds(out: str) -> tuple[int, str]:
    """k8s/netpol_probe.py imds's line -> the state, and a line. Reachable: the metadata service gave
    a pod off the host network a token (discarded in the pod, never printed)."""
    line = next((ln for ln in out.splitlines() if ln.startswith("IMDS-PROBE ")), "")
    if not line:
        return IMDS_ERROR, "the probe printed nothing usable: " + " ".join(out.split())[:300]
    r = json.loads(line[len("IMDS-PROBE "):])
    state = r.get("state")
    if state == "reachable":
        return IMDS_REACHABLE, f"a pod gets a token from {r.get('target')} (HTTP {r.get('http')}): the hop limit lets pods in"
    if state == "no-answer":
        return IMDS_UNREACHABLE, f"connected to {r.get('target')}, no answer to the token request: the hop limit of 1"
    if state == "no-connection":
        return IMDS_UNREACHABLE, f"no connection to {r.get('target')} ({r.get('error', '')}): a NetworkPolicy, or the hop limit"
    return IMDS_ERROR, f"unexpected probe result: {json.dumps(r, sort_keys=True)[:300]}"


def fs_policy(doc: dict) -> tuple[bool, str]:
    """The file system's policy: none (phase 1: EFS lets in any client that reaches a mount target),
    or phase 2's (TLS required, mounts only by the named roles)."""
    raw = (doc or {}).get("Policy")
    if not raw:
        return True, "none: any NFS client that reaches a mount target may mount (until phase 2's terraform apply)"
    pol = json.loads(raw) if isinstance(raw, str) else raw
    sts = pol.get("Statement") or []
    sts = sts if isinstance(sts, list) else [sts]

    def listed(v):
        return [v] if isinstance(v, str) else list(v or [])

    tls = False
    who: set[str] = set()
    for s in sts:
        secure = {k.lower(): listed(v) for k, v in ((s.get("Condition") or {}).get("Bool") or {}).items()}
        if s.get("Effect") == "Deny" and [str(x).lower() for x in secure.get("aws:securetransport", [])] == ["false"]:
            tls = True
        if s.get("Effect") == "Allow":
            who |= {a.rsplit("/", 1)[-1] for a in listed((s.get("Principal") or {}).get("AWS"))}
    anyone = "*" in who
    detail = f"{'TLS required' if tls else 'TLS NOT required'}; mounts allowed to {', '.join(sorted(who)) or 'nobody'}"
    if anyone:
        detail += " (anyone: not the policy phase 2 sets)"
    return tls and not anyone, detail


# ---- command line --------------------------------------------------------------------------------------

def _stdin_json():
    data = sys.stdin.read()
    return json.loads(data) if data.strip() else {}


def main(argv: list[str]) -> int:
    cmd, args = (argv[0] if argv else ""), argv[1:]
    if cmd == "pv-patches" and len(args) == 2:
        for name, patch in pv_patches(_stdin_json(), _opts(args[0]), int(args[1])):
            print(name, json.dumps(patch, separators=(",", ":")))
        return 0
    if cmd == "stamp":
        print(stamp(_stdin_json()))
        return 0
    if cmd == "storageclass" and len(args) == 1:
        ok, line = storageclass(_stdin_json(), _opts(args[0]))
        print(line)
        return 0 if ok else 1
    if cmd == "mounts" and len(args) == 1:
        d = _stdin_json()
        ok, problems, notes = mounts(d.get("pvs") or {}, d.get("pods") or {}, _opts(args[0]))
        print("; ".join(notes))
        for p in problems:
            print(p)
        return 0 if ok else 1
    if cmd == "identities" and args:
        ok, lines = identities(_stdin_json(), args)
        print("\n".join(lines))
        return 0 if ok else 1
    if cmd == "lb-controller" and len(args) == 2:
        ok, line = lb_controller(_stdin_json(), args[0], args[1])
        print(line)
        return 0 if ok else 1
    if cmd == "nodes":
        data = sys.stdin.read()
        code, line = nodes(json.loads(data) if data.strip() else [])
        print(line)
        return code
    if cmd == "imds":
        code, line = imds(sys.stdin.read())
        print(line)
        return code
    if cmd == "fs-policy":
        ok, line = fs_policy(_stdin_json())
        print(line)
        return 0 if ok else 1
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
