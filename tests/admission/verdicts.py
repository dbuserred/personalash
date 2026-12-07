"""Do the admission policies refuse exactly what tests/admission/cases.yaml says?

    python3 tests/admission/verdicts.py [--kyverno <the kyverno CLI>] [--keep <dir>]

Renders deploy/aws/policies/strata-policies.yaml for staging (Enforce), writes the sample objects of
cases.yaml, runs `kyverno apply` over them, and compares every check's verdict on every object with the
table. Exits 1 on any difference, printing each; 0 when the policies agree with the table.

The signature policy is left out (it needs a registry and a signer: the kind rehearsal checks it), so
is controller-changes-pg-hba-only (an UPDATE by a service account; see cases.yaml).
--kyverno defaults to $KYVERNO, else `kyverno` on the PATH. CI runs it with the pinned kyverno-cli image
(.github/workflows/test.yml, "admission policy verdicts").
"""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
CEL = ROOT / "deploy/aws/policies/strata-policies.yaml"
# Not compared (see the docstring): the signature checks, and the one that needs an UPDATE's old object.
LEFT_OUT = {"verify-control-plane-image", "controller-changes-pg-hba-only"}
PGBOUNCER = "ghcr.io/cloudnative-pg/pgbouncer:1.26.1@sha256:" + "ab" * 32


def _load_policies_module():
    spec = importlib.util.spec_from_file_location("cp_policies", ROOT / "deploy/aws/policies.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def merge(base, patch):
    """RFC 7386 JSON merge patch: dicts merge, null removes, anything else replaces."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    out = copy.deepcopy(base) if isinstance(base, dict) else {}
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        else:
            out[k] = merge(out.get(k), v)
    return out


def _fill(o, table: dict):
    text = json.dumps(o)
    for k, v in table.items():
        text = text.replace(k, v)
    return json.loads(text)


def objects(cases_doc: dict) -> list[dict]:
    """The sample object of each case, named after it."""
    fills = {"OURS": cases_doc["ours"], "DIGEST": cases_doc["digest"], "PGBOUNCER": PGBOUNCER}
    out = []
    for case in cases_doc["cases"]:
        if case.get("kind") == "Pooler":
            o = copy.deepcopy(cases_doc["pooler"])
            tmpl = o["spec"]["template"]
            tmpl["metadata"] = merge(tmpl.get("metadata"), case.get("pooler_metadata") or {})
            tmpl["spec"] = merge(tmpl["spec"], case.get("pooler_spec") or {})
            tmpl["spec"]["containers"][0] = merge(tmpl["spec"]["containers"][0], case.get("pooler_container") or {})
        else:
            o = copy.deepcopy(cases_doc["base"])
            o["metadata"] = merge(o["metadata"], case.get("metadata") or {})
            o["spec"] = merge(o["spec"], case.get("spec") or {})
            first = o["spec"]["containers"][0]
            o["spec"]["containers"][0] = merge(first, case.get("container") or {})
            if "image" in case:
                o["spec"]["containers"][0]["image"] = case["image"]
            for field, items in (case.get("add") or {}).items():
                if field.endswith("ontainers"):
                    items = [merge(first, i) for i in items]
                o["spec"][field] = list(o["spec"].get(field) or []) + items
        o["metadata"]["name"] = case["name"]
        o["metadata"]["namespace"] = case.get("namespace", "cp")
        out.append(_fill(o, fills))
    return out


def rendered(pol) -> list[dict]:
    """The policies for staging in Enforce, the signature policy and LEFT_OUT left out."""
    src = [d for d in yaml.safe_load_all(CEL.read_text()) if d]
    items = pol.render(src, "Enforce", "staging", pgbouncer=PGBOUNCER)
    return [p for p in items if p["kind"] != "ImageValidatingPolicy"
            and p["metadata"]["annotations"]["policies.strata/check"] not in LEFT_OUT]


def check_of(policy: dict) -> dict[str, str]:
    return {p["metadata"]["name"]: p["metadata"]["annotations"]["policies.strata/check"] for p in policy}


def run(kyverno: str, policies: list[dict], objs_file: Path, work: Path, label: str) -> list[dict]:
    pfile = work / f"{label}-policies.yaml"
    pfile.write_text(yaml.safe_dump_all(policies, sort_keys=False))
    r = subprocess.run([kyverno, "apply", str(pfile), "--resource", str(objs_file), "--policy-report",
                        "--output-format", "json", "--remove-color", "--crd-paths", str(HERE / "pooler-crd.yaml")],
                       capture_output=True, text=True)
    (work / f"{label}-out.txt").write_text(r.stdout + "\n--- stderr\n" + r.stderr)
    # `kyverno apply` exits 1 when anything fails: that's expected; its report is what counts.
    start = r.stdout.find("{")
    if start < 0:
        raise SystemExit(f"kyverno apply ({label}) printed no report (exit {r.returncode}):\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    report, _ = json.JSONDecoder().raw_decode(r.stdout[start:])
    reports = report.get("items") if report.get("kind", "").endswith("List") else [report]
    results = []
    for rep in reports:
        for res in rep.get("results") or []:
            results.append(res)
    return results


def verdicts(results: list[dict], checks: dict[str, str]) -> tuple[dict[str, set[str]], list[str]]:
    """{object name: the checks it fails}, and anything that errored (a broken expression)."""
    fails: dict[str, set[str]] = {}
    errors = []
    for res in results:
        check = checks.get(res.get("policy"), "?" + str(res.get("policy")))
        for obj in res.get("resources") or [{}]:
            name = obj.get("name", "?")
            if res.get("result") == "fail":
                fails.setdefault(name, set()).add(check)
            elif res.get("result") == "error":
                errors.append(f"{name}: {res.get('policy')}: {res.get('message')}")
    return fails, errors


def compare(cases: list[dict], got: dict[str, set[str]]) -> list[str]:
    problems = []
    for case in cases:
        want = set(case["fails"]) - LEFT_OUT
        g = got.get(case["name"], set())
        if g != want:
            extra, missing = sorted(g - want), sorted(want - g)
            problems.append(f"{case['name']}: "
                            + "; ".join(x for x in (f"also fails {extra}" if extra else "",
                                                    f"doesn't fail {missing}" if missing else "") if x))
    return problems


def coverage(cases: list[dict], checks: set[str]) -> list[str]:
    """Every compared check fails on some case and passes on another: the table exercises it."""
    failing = {c for case in cases for c in case["fails"]}
    return [f"no case fails {c}" for c in sorted(checks - LEFT_OUT - failing)]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kyverno", default=os.environ.get("KYVERNO") or shutil.which("kyverno") or "kyverno")
    ap.add_argument("--keep", help="write the rendered policies, the objects and kyverno's output here")
    args = ap.parse_args(argv)
    doc = yaml.safe_load((HERE / "cases.yaml").read_text())
    names = [c["name"] for c in doc["cases"]]
    if len(names) != len(set(names)):
        raise SystemExit("cases.yaml: two cases with one name")
    pol = _load_policies_module()
    policies = rendered(pol)
    work = Path(args.keep or tempfile.mkdtemp(prefix="admission-verdicts-"))
    work.mkdir(parents=True, exist_ok=True)
    objs_file = work / "objects.yaml"
    objs_file.write_text(yaml.safe_dump_all(objects(doc), sort_keys=False))
    checks = check_of(policies)
    got, errors = verdicts(run(args.kyverno, policies, objs_file, work, "policies"), checks)
    problems = ([f"error: {e}" for e in errors] + coverage(doc["cases"], set(checks.values()))
                + compare(doc["cases"], got))
    print(f"admission verdicts: {len(doc['cases'])} cases, {len(policies)} policies (work: {work})")
    for p in problems:
        print("  DIFFERENT: " + p)
    if problems:
        return 1
    print("  every case as the table says")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
