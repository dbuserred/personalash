"""The admission policies (deploy/aws/policies/cluster-policies.yaml) for one mode and environment, and
what the policy reports say (deploy/aws/README.md, "Admission policies").

    kubectl create --dry-run=client -o json -f policies/cluster-policies.yaml -f policies/strata-policies.yaml \\
      | python3 policies.py render <Audit|Enforce> <staging|rehearsal> [--key <cosign.pub> | --no-signatures]
                                   [--repository <owner/name>] [--cel-mode <Audit|Enforce>]
    kubectl get policyreports.wgpolicyk8s.io -A -o json | python3 policies.py report [--strict]

render prints the ClusterPolicies to apply (a JSON List):
  * Audit: failures are reported, never refused; the webhooks fail open (failurePolicy Ignore);
    image references are not rewritten (a tag the signature check resolved stays a tag).
  * Enforce: failures are refused; the webhooks fail closed (Fail) for our namespaces only (the
    matchConditions); a verified image is pinned to the digest that was verified (mutateDigest).
  * staging: our images are the ECR repositories cp-*/... (under each of ECR's hostnames), signed
    keyless by the staging workflow on main of --repository (default: the repository in the file,
    or CP_SIGNER_REPOSITORY).
  * both: images come only from this environment's registry or the third-party repositories the
    file lists (allowed-registries), and the Poolers' pod template names the PgBouncer image
    pg_endpoint.py pins (strata-poolers).
  * rehearsal: our images are the kind registry's (kind-registry:5000), signed with the rehearsal's
    one-run key (--key: its public key), without Rekor; the registry is plain HTTP. A rehearsal of
    an image loaded into kind (no registry, no key: a laptop) leaves the signature policy out
    (--no-signatures).

The policies.kyverno.io/v1 policies (strata-policies.yaml: ValidatingPolicy, ImageValidatingPolicy) get
the same environment, and --cel-mode for their mode (default Audit: in the migration's stage 1 they
report beside the ClusterPolicies, refusing and rewriting nothing).

report prints the failures (and a count per rule) from the PolicyReports; --strict exits 1 if any.
Only the standard library: deploy.sh runs it wherever kubectl runs.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import re
import sys

MODES = ("Audit", "Enforce")
ENVIRONMENTS = ("staging", "rehearsal")
FILE_REPOSITORY = "dbuserred/personalash"  # what cluster-policies.yaml names; --repository replaces it
# Our ECR repositories under every hostname ECR serves them at (the nodes' credential provider
# authenticates them all): the standard endpoint, FIPS, and the dual-stack ones.
STAGING_IMAGES = ("*.dkr.ecr.*.amazonaws.com/cp-*/*", "*.dkr.ecr-fips.*.amazonaws.com/cp-*/*",
                  "*.dkr-ecr.*.on.aws/cp-*/*", "*.dkr-ecr-fips.*.on.aws/cp-*/*")
REHEARSAL_IMAGES = "kind-registry:5000/*"
OURS = [*STAGING_IMAGES, REHEARSAL_IMAGES]  # as the file lists them; render keeps one environment's
REKOR = "https://rekor.sigstore.dev"
# The checks a pod may skip with policies.strata/exception (and a reason): strata-pod-security's.
EXCEPTABLE = ("run-as-non-root", "no-privilege-escalation", "drop-all-capabilities", "added-capabilities",
              "read-only-root-fs", "privileged", "host-namespaces", "host-path")
# strata-pod-security's rules no exception skips.
NON_EXCEPTABLE = ("allowed-capabilities", "seccomp", "proc-mount", "apparmor", "sysctls", "volume-types",
                  "host-process")
PGBOUNCER_PLACEHOLDER = "__PGBOUNCER_IMAGE__"
CEL_KINDS = ("ValidatingPolicy", "ImageValidatingPolicy")
OURS_PLACEHOLDER = "__OURS_RE__"
PIN = re.compile(r"[a-z0-9][a-z0-9./_-]*:[A-Za-z0-9][A-Za-z0-9._-]*@sha256:[0-9a-f]{64}")
HERE = os.path.dirname(os.path.abspath(__file__))


def pgbouncer_image() -> str:
    """The PgBouncer image pg_endpoint.py pins (its file sits next to this one; standard library only)."""
    spec = importlib.util.spec_from_file_location("cp_pg_endpoint_pin", os.path.join(HERE, "pg_endpoint.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.PGBOUNCER_IMAGE


def load_stream(text: str) -> list[dict]:
    """kubectl's JSON (one object, a List, or several objects one after another)."""
    out, dec, i = [], json.JSONDecoder(), 0
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        obj, i = dec.raw_decode(text, i)
        out.extend(obj.get("items", []) if obj.get("kind") == "List" else [obj])
    return [o for o in out if o.get("kind") in ("ClusterPolicy", *CEL_KINDS)]


def _keyed(public_key: str) -> list[dict]:
    return [{"count": 1, "entries": [{"keys": {
        "publicKeys": public_key,
        # The rehearsal signs offline: no transparency log entry, no certificate timestamp.
        "rekor": {"url": REKOR, "ignoreTlog": True},
        "ctlog": {"ignoreSCT": True},
    }}]}]


def signer_subject(repository: str) -> str:
    """The certificate identity of the staging workflow on main: only it signs what staging runs."""
    return rf"^https://github\.com/{re.escape(repository)}/\.github/workflows/staging\.yml@refs/heads/main$"


def _for_repository(policy: dict, repository: str) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise SystemExit(f"--repository must be owner/name, not {repository!r}")

    def walk(o):
        if isinstance(o, dict):
            if "subjectRegExp" in o:
                o["subjectRegExp"] = signer_subject(repository)
            if o.get("value") == f"https://github.com/{FILE_REPOSITORY}":
                o["value"] = f"https://github.com/{repository}"
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(policy)
    return policy


def glob_regex(globs: list[str]) -> str:
    """Kyverno's image globs (* any run of characters, ? one) as one RE2 expression for CEL's
    matches(); no glob at all matches nothing (no image reference is empty)."""
    if not globs:
        return "^$"
    def one(g: str) -> str:
        return "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in g)
    return "^(" + "|".join(one(g) for g in globs) + ")$"


def _render_cel(policy: dict, mode: str, env: str, ours: list[str], public_key: str | None,
                repository: str) -> dict:
    """A policies.kyverno.io/v1 policy for one mode and environment (strata-policies.yaml)."""
    text = json.dumps(policy).replace(OURS_PLACEHOLDER, glob_regex(ours).replace("\\", "\\\\"))
    text = text.replace(f"https://github.com/{FILE_REPOSITORY}'", f"https://github.com/{repository}'")
    p = _for_repository(json.loads(text), repository)
    spec = p["spec"]
    spec["validationActions"] = ["Deny"] if mode == "Enforce" else ["Audit"]
    spec["failurePolicy"] = "Fail" if mode == "Enforce" else "Ignore"
    if p["kind"] == "ImageValidatingPolicy":
        spec["matchImageReferences"] = [{"glob": g} for g in ours]
        # Audit leaves references as they are; Enforce pins each pod to the digest it checked.
        spec["validationConfigurations"] = {**spec.get("validationConfigurations", {}),
                                            "mutateDigest": mode == "Enforce", "verifyDigest": mode == "Enforce"}
        if env == "rehearsal":
            spec["credentials"] = {"allowInsecureRegistry": True}
            for att in spec["attestors"]:
                # The rehearsal signs offline with a one-run key: no transparency log, no SCT.
                att["cosign"] = {"key": {"data": public_key},
                                 "ctlog": {"insecureIgnoreTlog": True, "insecureIgnoreSCT": True}}
    return p


def _ours_first(value, ours: list[str]):
    """A condition's list that starts with every registry of ours: this environment's only."""
    if isinstance(value, list) and value[:len(OURS)] == OURS:
        return list(ours) + value[len(OURS):]
    return value


def render(policies: list[dict], mode: str, env: str, public_key: str | None = None,
           repository: str | None = None, signatures: bool = True, pgbouncer: str | None = None,
           cel_mode: str = "Audit") -> list[dict]:
    if cel_mode not in MODES:
        raise SystemExit(f"--cel-mode must be one of {MODES}, not {cel_mode!r}")
    if mode not in MODES:
        raise SystemExit(f"mode must be one of {MODES}, not {mode!r}")
    if env not in ENVIRONMENTS:
        raise SystemExit(f"environment must be one of {ENVIRONMENTS}, not {env!r}")
    if env == "rehearsal" and signatures and not (public_key or "").strip().startswith("-----BEGIN PUBLIC KEY-----"):
        raise SystemExit("the rehearsal needs --key (the PEM public key its image was signed with) or --no-signatures")
    pgbouncer = pgbouncer or pgbouncer_image()
    if not PIN.fullmatch(pgbouncer):
        raise SystemExit(f"the PgBouncer image must be pinned name:tag@sha256:..., not {pgbouncer!r}")
    out = []
    ours = list(STAGING_IMAGES) if env == "staging" else [REHEARSAL_IMAGES]
    for policy in policies:
        signature_policy = policy["kind"] == "ImageValidatingPolicy" or (
            policy["kind"] == "ClusterPolicy" and any("verifyImages" in r for r in policy["spec"]["rules"]))
        if not signatures and signature_policy:
            continue  # a rehearsal of an image loaded into kind, unsigned (no CI): no signature to check
        policy = json.loads(json.dumps(policy).replace(PGBOUNCER_PLACEHOLDER, pgbouncer))
        if policy["kind"] in CEL_KINDS:
            # Our registries count as ours only where their signature is checked (as for the
            # ClusterPolicies below): this environment's, and none without the signature policy.
            p = _render_cel(copy.deepcopy(policy), cel_mode, env, ours if signatures else [], public_key,
                            repository or FILE_REPOSITORY)
            if p["kind"] == "ImageValidatingPolicy":
                p["spec"]["matchImageReferences"] = [{"glob": g} for g in ours]
            p.setdefault("metadata", {}).setdefault("labels", {})["app.kubernetes.io/managed-by"] = "deploy.sh"
            p["metadata"]["annotations"] = {**(p["metadata"].get("annotations") or {}),
                                            "policies.strata/mode": cel_mode, "policies.strata/environment": env}
            for key in ("creationTimestamp", "resourceVersion", "uid", "generation"):
                p["metadata"].pop(key, None)
            p.pop("status", None)
            out.append(p)
            continue
        p = _for_repository(copy.deepcopy(policy), repository or FILE_REPOSITORY)
        p.setdefault("metadata", {}).setdefault("labels", {})["app.kubernetes.io/managed-by"] = "deploy.sh"
        p["metadata"]["annotations"] = {**(p["metadata"].get("annotations") or {}),
                                        "policies.strata/mode": mode, "policies.strata/environment": env}
        for key in ("creationTimestamp", "resourceVersion", "uid", "generation"):
            p["metadata"].pop(key, None)
        p.pop("status", None)
        spec = p["spec"]
        spec.setdefault("webhookConfiguration", {})["failurePolicy"] = "Fail" if mode == "Enforce" else "Ignore"
        for rule in spec["rules"]:
            if "validate" in rule:
                rule["validate"]["failureAction"] = mode
                # Our images are exempt from the digest rule, and allowed at all, only where their
                # signature is checked: this environment's registry, not the other's (and nowhere
                # without the signature policy).
                for fe in rule["validate"].get("foreach", []):
                    for block in (fe.get("preconditions") or {}, (fe.get("deny") or {}).get("conditions") or {}):
                        for cond in block.get("all", []) + block.get("any", []):
                            if "value" in cond:
                                cond["value"] = _ours_first(cond["value"], ours if signatures else [])
            for iv in rule.get("verifyImages", []):
                iv["failureAction"] = mode
                # Audit leaves references as they are (Kyverno refuses mutateDigest in Audit);
                # Enforce pins each pod to the digest whose signature it checked.
                iv["mutateDigest"] = iv["verifyDigest"] = mode == "Enforce"
                iv["imageReferences"] = list(ours)
                if env == "rehearsal":
                    iv["imageRegistryCredentials"] = {"allowInsecureRegistry": True}
                    iv["attestors"] = _keyed(public_key)
                    for att in iv.get("attestations", []):
                        att["attestors"] = _keyed(public_key)
        out.append(p)
    return out


# ---- reports ------------------------------------------------------------------------------------------

def failures(reports: dict) -> list[dict]:
    """Every fail and error result in the PolicyReports, with the resource it is about."""
    rows = []
    for rep in reports.get("items", []):
        scope = rep.get("scope") or {}
        for r in rep.get("results") or []:
            if r.get("result") not in ("fail", "error"):
                continue
            res = (r.get("resources") or [scope])[0]
            rows.append({
                "namespace": res.get("namespace") or rep.get("metadata", {}).get("namespace", ""),
                "kind": res.get("kind", ""), "name": res.get("name", ""),
                "policy": r.get("policy", ""), "rule": r.get("rule") or "", "result": r["result"],
                "message": " ".join(str(r.get("message", "")).split()),
            })
    rows.sort(key=lambda x: (x["namespace"], x["kind"], x["name"], x["policy"], x["rule"]))
    return rows


def summary(reports: dict) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for rep in reports.get("items", []):
        for r in rep.get("results") or []:
            if not str(r.get("policy", "")).startswith("strata-"):
                continue
            # A policies.kyverno.io policy is one check: its results name no rule.
            key = f"{r.get('policy')}/{r['rule']}" if r.get("rule") else str(r.get("policy"))
            row = out.setdefault(key, {"pass": 0, "fail": 0, "error": 0, "skip": 0})
            row[r.get("result", "skip")] = row.get(r.get("result", "skip"), 0) + 1
    return dict(sorted(out.items()))


def report_text(reports: dict) -> str:
    lines = ["Admission policies: results per rule (pass / fail / error / skip)", ""]
    s = summary(reports)
    if not s:
        lines.append("  no results yet (the background scan runs within the hour; admission results appear as pods start)")
    for rule, c in s.items():
        lines.append(f"  {rule:<58} {c['pass']:>5} {c['fail']:>5} {c.get('error', 0):>5} {c['skip']:>5}")
    rows = [r for r in failures(reports) if r["policy"].startswith("strata-")]
    lines += ["", f"Violations: {len(rows)}"]
    for r in rows:
        check = f"{r['policy']}/{r['rule']}" if r["rule"] else r["policy"]
        lines.append(f"  {r['namespace']}/{r['kind']}/{r['name']}: {check} ({r['result']}): {r['message'][:220]}")
    if rows:
        lines += ["", "Fix the workload, or give its pod template policies.strata/exception (the checks) and",
                  "policies.strata/exception-reason (why); see deploy/aws/policies/cluster-policies.yaml."]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if len(argv) >= 3 and argv[0] == "render":
        mode, env, rest = argv[1], argv[2], argv[3:]
        key = repository = None
        signatures, cel_mode = True, "Audit"
        while rest:
            if rest[0] == "--no-signatures":
                signatures, rest = False, rest[1:]
                continue
            flag, value, rest = rest[0], rest[1] if len(rest) > 1 else "", rest[2:]
            if flag == "--key":
                key = open(value).read()
            elif flag == "--repository":
                repository = value
            elif flag == "--cel-mode":
                cel_mode = value
            else:
                raise SystemExit(f"unknown option {flag}")
        repository = repository or os.environ.get("CP_SIGNER_REPOSITORY") or FILE_REPOSITORY
        policies = load_stream(sys.stdin.read())
        if not policies:
            raise SystemExit("no policy on stdin")
        items = render(policies, mode, env, key, repository, signatures, cel_mode=cel_mode)
        print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}, sort_keys=True))
        return 0
    if argv and argv[0] == "report":
        reports = json.load(sys.stdin)
        print(report_text(reports))
        return 1 if "--strict" in argv and [r for r in failures(reports) if r["policy"].startswith("strata-")] else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    import signal
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # `... report | head` stops quietly
    sys.exit(main(sys.argv[1:]))
