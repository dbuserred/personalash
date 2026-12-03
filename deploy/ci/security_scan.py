"""Helpers for CI's security scans (docs/security-scanning.md; .github/workflows/test.yml).

    python3 deploy/ci/security_scan.py semgrep-rules RULES_CHECKOUT OUT.json
        From a checkout of semgrep/semgrep-rules pinned by commit (job `sast`), every rule whose
        metadata says `category: security`, for the languages this repository has: Python,
        JavaScript (the dashboard's static files), HTML templates, the generic secret patterns and
        GitHub Actions workflows. Correctness and style rules are left out: not what the job is for.

    python3 deploy/ci/security_scan.py semgrep-gate SEMGREP.json
        Prints every finding, and exits 1 when one has severity ERROR (Semgrep's "high"). WARNING and
        INFO findings are listed but do not fail the job. A false positive is suppressed where it is,
        with a `nosemgrep` comment naming the rule and, after ` -- `, the reason
        (tests/test_ci_security_scanners.py checks the reason is there).

    python3 deploy/ci/security_scan.py k8s-render OUT_DIR MANIFEST...
        The manifests deploy.sh applies, with their __PLACEHOLDERS__ filled in the way deploy.sh
        fills them (an ECR image by tag, `suspend: false`, a replica count...), so kube-linter (job
        `iac`) reads every object: one whose `replicas: __API_REPLICAS__` doesn't decode is skipped
        by kube-linter with only a warning. A placeholder this script doesn't know fails the run.

Runs inside the pinned Semgrep image (ruamel.yaml) and anywhere with PyYAML.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

# The semgrep-rules directories the scan draws from.
SEMGREP_SOURCES = ("python", "javascript", "html", "generic/secrets", "yaml/github-actions")
SEMGREP_BLOCKING = {"ERROR"}

# What deploy.sh puts in place of each placeholder (representative values of the right type).
PLACEHOLDERS = {
    "IMAGE": "123456789012.dkr.ecr.us-east-1.amazonaws.com/cp-staging/control-plane:0123456789ab",
    "ENGINE_IMAGE": "ghcr.io/cloudnative-pg/postgresql:17.12-system-trixie@sha256:3ff66fa8a4f0debce875b8c5d58d6ce7c3218736a976f70d9dd658ffa81698cc",
    "PULL": "IfNotPresent",
    "SUSPEND": "false",
    "SKIP_SURFACES": "",  # the isolation canary's skipped controls (empty on staging)
    "API_REPLICAS": "2",
    "WORKERS": "2",
    "CPU": '"2"',
    "DEADLINE": "3600",
    "NAME": "capacity-step",
    "CMD": '"python", "-m", "loadtest.capacity"',
    "MODE": "writer",
    "REGION": "us-east-1",
    "SOURCE_PATH": "s3://engine-bucket/engine",
    "ROLE_ARN": "arn:aws:iam::123456789012:role/cp-restore-drill",
    "STORAGE_CLASS": "cp-gp3",
    "STORAGE_SIZE": "50Gi",
    "REPORT_URL": "http://cp-control-plane:8080/v1/platform/recovery-tests",
    "WAREHOUSE": "s3://datasets-bucket/iceberg",
    "HIDE_SECRETS": "1",
    "PUBLIC_URL": "https://console.example.com",
    "ENVIRONMENT": "staging",
    "ENGINE_ROLE": "writer",
    "CP_NAMESPACE": "cp",
    "RULES_CHECKSUM": "0123456789abcdef",
    "ALERTMANAGER_CHECKSUM": "0123456789abcdef",
    "PROMETHEUS_CHECKSUM": "0123456789abcdef",
    # Strata Cache (deploy/aws/k8s/cache.yaml; deploy.sh strata_cache)
    "CACHE_STORAGE_CLASS": "cp-gp3",
    "CACHE_STORAGE_SIZE": "10Gi",
    "CACHE_MEMORY_REQUEST": "1280Mi",
    "CACHE_MEMORY_LIMIT": "1536Mi",
    "CACHE_PROXY_REPLICAS": "2",
}
_PLACEHOLDER = re.compile(r"__([A-Z0-9_]+?)__")


def _load_yaml(text: str):
    try:
        from ruamel.yaml import YAML
    except ImportError:  # outside the Semgrep image
        import yaml

        return yaml.safe_load(text)
    return YAML(typ="safe", pure=True).load(text)


def semgrep_rules(root: pathlib.Path) -> list[dict]:
    rules, seen = [], set()
    for source in SEMGREP_SOURCES:
        for f in sorted((root / source).rglob("*")):
            if f.suffix not in (".yaml", ".yml") or f.name.endswith((".test.yaml", ".test.yml", ".fixed.yaml")):
                continue
            doc = _load_yaml(f.read_text())
            if not isinstance(doc, dict):
                continue
            for rule in doc.get("rules") or []:
                meta = rule.get("metadata") or {}
                if meta.get("category") != "security" or rule.get("id") in seen:
                    continue
                seen.add(rule["id"])
                rules.append(rule)
    return rules


def semgrep_gate(results: dict) -> int:
    found = sorted(results.get("results", []), key=lambda r: (r["extra"]["severity"], r["path"], r["start"]["line"]))
    blocking = 0
    for r in found:
        sev = r["extra"]["severity"]
        blocking += sev in SEMGREP_BLOCKING
        print(f"{sev:8} {r['path']}:{r['start']['line']}  {r['check_id'].rsplit('.', 1)[-1]}")
    for e in results.get("errors", []):
        # Files Semgrep can't parse (Helm templates are not YAML) are noted, not fatal.
        print(f"note: {e.get('type')}: {str(e.get('message'))[:160]}")
    print(f"{len(found)} finding(s), {blocking} blocking (severity {', '.join(sorted(SEMGREP_BLOCKING))})")
    return 1 if blocking else 0


def k8s_render(text: str) -> str:
    unknown = sorted({m for m in _PLACEHOLDER.findall(text) if m not in PLACEHOLDERS})
    if unknown:
        raise SystemExit(f"unknown placeholder(s) {unknown}: add them to PLACEHOLDERS in {__file__}")
    return _PLACEHOLDER.sub(lambda m: PLACEHOLDERS[m.group(1)], text)


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "semgrep-rules":
        rules = semgrep_rules(pathlib.Path(argv[1]))
        if len(rules) < 100:  # the checkout is missing or its layout changed: never scan with no rules
            print(f"only {len(rules)} security rules selected; is {argv[1]} a semgrep-rules checkout?")
            return 2
        pathlib.Path(argv[2]).write_text(json.dumps({"rules": rules}, default=str))
        print(f"{len(rules)} security rules")
        return 0
    if len(argv) == 2 and argv[0] == "semgrep-gate":
        return semgrep_gate(json.loads(pathlib.Path(argv[1]).read_text()))
    if len(argv) >= 3 and argv[0] == "k8s-render":
        out = pathlib.Path(argv[1])
        out.mkdir(parents=True, exist_ok=True)
        for src in map(pathlib.Path, argv[2:]):
            # deploy/aws/k8s/tour-job.yaml -> deploy-aws-k8s-tour-job.yaml: unique, and findings name it.
            (out / "-".join(src.parts)).write_text(k8s_render(src.read_text()))
        print(f"rendered {len(argv) - 2} manifest(s) into {out}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
