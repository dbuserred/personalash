"""AWS checks some descriptions against a character set that `terraform validate` doesn't know:
security groups and their rules, and WAFv2 resources. A description outside it fails only at
apply time (as staging's first apply after PR #69/#71 did, on an apostrophe), so check here."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "deploy" / "aws" / "terraform"
# EC2: "a-z, A-Z, 0-9, spaces, and ._-:/()#,@[]+=&;{}!$*" (CreateSecurityGroup, rule descriptions).
SG = re.compile(r"^[a-zA-Z0-9. _\-:/()#,@\[\]+=&;{}!$*]*$")
# WAFv2: ^[\w+=:#@/\-,\.][\w+=:#@/\-,\.\s]+[\w+=:#@/\-,\.]$
WAF = re.compile(r"^[\w+=:#@/\-,.][\w+=:#@/\-,.\s]+[\w+=:#@/\-,.]$")


def _descriptions():
    for f in sorted(ROOT.rglob("*.tf")):
        text = f.read_text()
        for m in re.finditer(r'resource\s+"(aws_[a-z0-9_]+)"\s+"([^"]+)"\s*\{', text):
            depth, i = 1, m.end()
            while depth and i < len(text):
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
            for d in re.finditer(r'^\s*description\s*=\s*"((?:[^"\\]|\\.)*)"', text[m.end():i], re.M):
                # An interpolation is checked by what surrounds it (its value is a name).
                yield f.relative_to(ROOT), m.group(1), m.group(2), re.sub(r"\$\{[^}]*\}", "x", d.group(1))


def test_security_group_and_waf_descriptions_use_only_characters_aws_accepts():
    bad = []
    for f, kind, name, desc in _descriptions():
        if kind.startswith(("aws_security_group", "aws_vpc_security_group")) and not SG.match(desc):
            bad.append(f"{f}: {kind}.{name}: {desc!r}")
        if kind.startswith("aws_wafv2") and not WAF.match(desc):
            bad.append(f"{f}: {kind}.{name}: {desc!r}")
    assert not bad, "descriptions AWS will refuse at apply time:\n" + "\n".join(bad)


def test_the_scan_sees_the_resources_it_guards():
    kinds = {kind for _, kind, _, _ in _descriptions()}
    assert "aws_security_group" in kinds and any(k.startswith("aws_wafv2") for k in kinds)
