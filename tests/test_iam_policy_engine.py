"""The IAM policy engine (control_plane/iam/policy.py), on its own: validation like IAM Access
Analyzer, and evaluation as AWS documents it. Table-driven; many rows are the examples from AWS's
IAM User Guide (policy evaluation logic, condition operators, ForAllValues/ForAnyValue, IfExists,
NotAction/NotResource, policy variables), with strata: actions in place of AWS ones.
TM-IAM-5 (evaluation) and TM-IAM-7 (size and cost) in docs/threat-model.md."""
import json
import time
from datetime import UTC, datetime

import pytest

from control_plane.iam import catalog as C
from control_plane.iam import managed as M
from control_plane.iam.policy import (
    Context,
    Match,
    Policy,
    decide,
    eval_condition_op,
    glob,
    parse_json,
    parse_operator,
    validate,
)

CAT = C.catalog()
ORG = "tnt_abc"
PRJ = f"arn:strata:us-east-1:{ORG}:project/prj_1"
PRJ2 = f"arn:strata:us-east-1:{ORG}:project/prj_2"
NOON = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)


def pol(*statements, name="p", kind="identity"):
    return Policy.from_doc(name, {"Version": "2012-10-17", "Statement": list(statements)}, kind=kind)


def ctx(**kw):
    base = {"aws:CurrentTime": NOON, "strata:PrincipalId": "usr_1"}
    base.update({k.replace("__", ":").replace("_SLASH_", "/"): v for k, v in kw.items()})
    return Context(base)


ALLOW_ALL = {"Effect": "Allow", "Action": "strata:*", "Resource": "*"}


# ---- evaluation logic ---------------------------------------------------------------------------------

def test_default_deny_explicit_allow_and_explicit_deny_wins():
    c = ctx()
    assert not decide("strata:GetProject", PRJ, c, identity=[]).allowed
    assert decide("strata:GetProject", PRJ, c, identity=[pol(ALLOW_ALL)]).allowed
    d = decide("strata:DeleteProject", PRJ, c, identity=[
        pol(ALLOW_ALL), pol({"Sid": "NoDeletes", "Effect": "Deny", "Action": "strata:Delete*", "Resource": "*"},
                            name="guard")])
    assert not d.allowed and d.reason == "explicit-deny" and d.deciding.sid == "NoDeletes"
    assert "guard/NoDeletes" in d.rule()


def test_deny_in_any_policy_type_wins_over_every_allow():
    deny = pol({"Sid": "D", "Effect": "Deny", "Action": "strata:RevealKeys", "Resource": "*"})
    allow = pol(ALLOW_ALL)
    for where in ("identity", "guardrails", "boundary", "caps"):
        kw = {"identity": [allow], "baseline": Match("StrataOwnerAccess", "managed", "OwnerAccess", "Allow", 0)}
        if where == "identity":
            kw["identity"] = [allow, deny]
        elif where == "caps":
            kw["caps"] = [[deny, allow]]
        else:
            kw[where] = [deny, allow]
        assert decide("strata:RevealKeys", PRJ, ctx(), **kw).reason == "explicit-deny", where


def test_guardrails_define_the_maximum():
    g = pol({"Effect": "Allow", "Action": ["strata:Get*", "strata:List*"], "Resource": "*"}, kind="guardrail")
    owner = Match("StrataOwnerAccess", "managed", "OwnerAccess", "Allow", 0)
    assert decide("strata:GetProject", PRJ, ctx(), identity=[], baseline=owner, guardrails=[g]).allowed
    d = decide("strata:DeleteProject", PRJ, ctx(), identity=[], baseline=owner, guardrails=[g])
    assert not d.allowed and d.reason == "guardrail-implicit-deny"
    # The guardrail alone grants nothing.
    assert decide("strata:GetProject", PRJ, ctx(), identity=[], guardrails=[g]).reason == "no-identity-allow"
    # No guardrails at all = no limit (like an organization without SCPs).
    assert decide("strata:DeleteProject", PRJ, ctx(), identity=[], baseline=owner, guardrails=None).allowed


def test_permission_boundary_caps_identity_policies():
    b = pol({"Effect": "Allow", "Action": "strata:*", "Resource": PRJ}, kind="boundary")
    ident = [pol(ALLOW_ALL)]
    assert decide("strata:UpdateProject", PRJ, ctx(), identity=ident, boundary=[b]).allowed
    d = decide("strata:UpdateProject", PRJ2, ctx(), identity=ident, boundary=[b])
    assert d.reason == "boundary-implicit-deny"
    # A boundary grants nothing on its own.
    assert decide("strata:UpdateProject", PRJ, ctx(), identity=[], boundary=[b]).reason == "no-identity-allow"


def test_caps_narrow_and_delegated_identities_cannot_widen():
    cap = pol({"Effect": "Allow", "Action": "strata:ExecuteSql", "Resource": "*"})
    base = Match("StrataDeveloperAccess", "managed", "DeveloperAccess", "Allow", 0)
    assert decide("strata:ExecuteSql", PRJ, ctx(), identity=[], baseline=base, caps=[[cap]]).allowed
    assert decide("strata:ApplyMigration", PRJ, ctx(), identity=[], baseline=base, caps=[[cap]]).reason == "cap-implicit-deny"
    # identity_may_allow=False: an Allow in the person's policy doesn't add to a delegation.
    assert not decide("strata:ExecuteSql", PRJ, ctx(), identity=[pol(ALLOW_ALL)], identity_may_allow=False).allowed


@pytest.mark.parametrize("statement,action,resource,expected", [
    # NotAction with Allow: everything except the listed actions (AWS doc example).
    ({"Effect": "Allow", "NotAction": "strata:DeleteProject", "Resource": "*"}, "strata:GetProject", PRJ, True),
    ({"Effect": "Allow", "NotAction": "strata:DeleteProject", "Resource": "*"}, "strata:DeleteProject", PRJ, False),
    ({"Effect": "Allow", "NotAction": "strata:Delete*", "Resource": "*"}, "strata:DeleteOrganization", PRJ, False),
    # NotResource: every resource except the listed ones.
    ({"Effect": "Allow", "Action": "strata:*", "NotResource": PRJ2}, "strata:GetProject", PRJ, True),
    ({"Effect": "Allow", "Action": "strata:*", "NotResource": PRJ2}, "strata:GetProject", PRJ2, False),
    # Wildcards in actions are case-insensitive, in resources they're case-sensitive.
    ({"Effect": "Allow", "Action": "STRATA:getproject", "Resource": "*"}, "strata:GetProject", PRJ, True),
    ({"Effect": "Allow", "Action": "strata:Get?roject", "Resource": "*"}, "strata:GetProject", PRJ, True),
    ({"Effect": "Allow", "Action": "strata:*", "Resource": f"arn:strata:*:{ORG}:project/prj_*"}, "strata:X", PRJ, True),
    ({"Effect": "Allow", "Action": "strata:*", "Resource": f"arn:strata:*:{ORG}:project/PRJ_*"}, "strata:X", PRJ, False),
    ({"Effect": "Allow", "Action": "strata:*", "Resource": "arn:strata:*:tnt_other:project/*"}, "strata:X", PRJ, False),
])
def test_action_and_resource_matching(statement, action, resource, expected):
    assert decide(action, resource, ctx(), identity=[pol(statement)]).allowed is expected


# ---- condition operators ------------------------------------------------------------------------------------

CASES = [
    # (operator, key, policy values, context value or None (absent), expected)
    ("StringEquals", "strata:PrincipalType", ["member"], "member", True),
    ("StringEquals", "strata:PrincipalType", ["member"], "Member", False),
    ("StringEqualsIgnoreCase", "strata:PrincipalType", ["MEMBER"], "member", True),
    ("StringNotEquals", "strata:PrincipalType", ["agent"], "member", True),
    ("StringNotEquals", "strata:PrincipalType", ["agent", "member"], "member", False),
    ("StringNotEquals", "strata:PrincipalType", ["agent"], None, True),     # negated + absent = true
    ("StringEquals", "strata:PrincipalType", ["member"], None, False),      # absent = false
    ("StringNotEqualsIgnoreCase", "strata:PrincipalType", ["MEMBER"], "member", False),
    ("StringLike", "strata:PrincipalName", ["*@example.com"], "ann@example.com", True),
    ("StringLike", "strata:PrincipalName", ["?nn@*"], "ann@example.com", True),
    ("StringLike", "strata:PrincipalName", ["*@example.com"], "ann@evil.com", False),
    ("StringNotLike", "strata:PrincipalName", ["*@example.com"], "ann@evil.com", True),
    ("StringNotLike", "strata:PrincipalName", ["*@example.com"], None, True),
    ("NumericLessThan", "strata:MfaAge", ["3600"], 120, True),
    ("NumericLessThan", "strata:MfaAge", ["3600"], 3600, False),
    ("NumericLessThanEquals", "strata:MfaAge", ["3600"], 3600, True),
    ("NumericGreaterThan", "strata:MfaAge", ["10"], 11, True),
    ("NumericGreaterThanEquals", "strata:MfaAge", ["10"], 9, False),
    ("NumericEquals", "strata:MfaAge", ["10"], 10, True),
    ("NumericNotEquals", "strata:MfaAge", ["10"], 10, False),
    ("NumericLessThan", "strata:MfaAge", ["3600"], None, False),
    ("DateGreaterThan", "aws:CurrentTime", ["2026-01-01T00:00:00Z"], NOON, True),
    ("DateLessThan", "aws:CurrentTime", ["2026-01-01T00:00:00Z"], NOON, False),
    ("DateLessThanEquals", "aws:CurrentTime", ["2026-11-27T12:00:00Z"], NOON, True),
    ("DateGreaterThanEquals", "aws:CurrentTime", [str(int(NOON.timestamp()))], NOON, True),   # epoch seconds
    ("DateEquals", "aws:CurrentTime", ["2026-11-27T12:00:00+00:00"], NOON, True),
    ("DateNotEquals", "aws:CurrentTime", ["2026-11-27T12:00:00Z"], NOON, False),
    ("Bool", "aws:MultiFactorAuthPresent", ["true"], True, True),
    ("Bool", "aws:MultiFactorAuthPresent", ["true"], False, False),
    ("Bool", "aws:MultiFactorAuthPresent", ["false"], None, False),        # absent: Bool false doesn't match
    ("BoolIfExists", "aws:MultiFactorAuthPresent", ["false"], None, True),  # the AWS doc's "deny unless MFA" idiom
    ("BoolIfExists", "aws:MultiFactorAuthPresent", ["false"], True, False),
    ("IpAddress", "aws:SourceIp", ["203.0.113.0/24"], "203.0.113.7", True),
    ("IpAddress", "aws:SourceIp", ["203.0.113.0/24"], "198.51.100.1", False),
    ("IpAddress", "aws:SourceIp", ["2001:db8::/32"], "2001:db8::1", True),
    ("IpAddress", "aws:SourceIp", ["203.0.113.0/24"], "2001:db8::1", False),
    ("NotIpAddress", "aws:SourceIp", ["203.0.113.0/24"], "198.51.100.1", True),
    ("NotIpAddress", "aws:SourceIp", ["203.0.113.0/24"], None, True),
    ("IpAddress", "aws:SourceIp", ["203.0.113.0/24"], None, False),
    ("ArnLike", "aws:PrincipalArn", ["arn:aws:iam::123456789012:role/ci-*"], "arn:aws:iam::123456789012:role/ci-deploy", True),
    ("ArnLike", "aws:PrincipalArn", ["arn:aws:iam::*:role/ci-*"], "arn:aws:iam::999999999999:role/ci-x", True),
    ("ArnLike", "aws:PrincipalArn", ["arn:aws:iam::123456789012:role/ci-*"], "arn:aws:iam::123456789012:user/ci-x", False),
    ("ArnEquals", "aws:PrincipalArn", ["arn:aws:iam::123456789012:role/*"], "arn:aws:iam::123456789012:role/a", True),
    ("ArnNotLike", "aws:PrincipalArn", ["arn:aws:iam::123456789012:role/ci-*"], "arn:aws:iam::123456789012:role/prod", True),
    ("ArnNotEquals", "aws:PrincipalArn", ["arn:aws:iam::123456789012:role/a"], "arn:aws:iam::123456789012:role/a", False),
    ("Null", "aws:PrincipalArn", ["true"], None, True),
    ("Null", "aws:PrincipalArn", ["true"], "arn:aws:iam::1:role/a", False),
    ("Null", "aws:PrincipalArn", ["false"], "arn:aws:iam::1:role/a", True),
    ("StringEqualsIfExists", "strata:Environment", ["staging"], None, True),
    ("StringEqualsIfExists", "strata:Environment", ["staging"], "prod", False),
    ("StringLikeIfExists", "strata:Environment", ["stag*"], "staging", True),
    # Set operators (AWS: "single-valued vs multivalued context keys").
    ("ForAnyValue:StringEquals", "strata:PrincipalTagKeys", ["team"], ["team", "cost"], True),
    ("ForAnyValue:StringEquals", "strata:PrincipalTagKeys", ["owner"], ["team", "cost"], False),
    ("ForAnyValue:StringEquals", "strata:PrincipalTagKeys", ["team"], None, False),
    ("ForAllValues:StringEquals", "strata:PrincipalTagKeys", ["team", "cost"], ["team"], True),
    ("ForAllValues:StringEquals", "strata:PrincipalTagKeys", ["team"], ["team", "cost"], False),
    ("ForAllValues:StringEquals", "strata:PrincipalTagKeys", ["team"], None, True),   # empty set: always true
    ("ForAllValues:StringEquals", "strata:PrincipalTagKeys", ["team"], [], True),
    ("ForAnyValue:StringNotEquals", "strata:OAuthScopes", ["admin"], ["read", "admin"], True),
    ("ForAllValues:StringNotEquals", "strata:OAuthScopes", ["admin"], ["read", "admin"], False),
    ("ForAllValues:StringLike", "strata:OAuthScopes", ["read*"], ["read", "read:x"], True),
    # Policy variables in condition values.
    ("StringEquals", "strata:PrincipalTag/owner", ["${strata:PrincipalId}"], "usr_1", True),
    ("StringEquals", "strata:PrincipalTag/owner", ["${strata:PrincipalId}"], "usr_2", False),
    ("StringLike", "strata:PrincipalName", ["${aws:username}*"], "x", False),  # an unresolved variable: no match
    ("StringEquals", "strata:PrincipalTag/env", ["${strata:Environment, 'dev'}"], "dev", True),  # default value
]


@pytest.mark.parametrize("op,key,values,value,expected", CASES, ids=[f"{c[0]}-{i}" for i, c in enumerate(CASES)])
def test_condition_operators(op, key, values, value, expected):
    c = ctx(**({key.replace(":", "__").replace("/", "_SLASH_"): value} if value is not None else {}))
    assert eval_condition_op(op, key, values, c) is expected


def test_condition_keys_are_case_insensitive_and_values_are_not():
    c = Context({"strata:PrincipalType": "member"})
    assert eval_condition_op("StringEquals", "STRATA:principaltype", ["member"], c)
    assert not eval_condition_op("StringEquals", "strata:PrincipalType", ["MEMBER"], c)


def test_multiple_keys_and_operators_are_and_values_are_or():
    st = {"Effect": "Allow", "Action": "strata:*", "Resource": "*",
          "Condition": {"StringEquals": {"strata:PrincipalType": ["member", "iam"]},
                        "IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}}
    p = [pol(st)]
    assert decide("strata:X", PRJ, Context({"strata:PrincipalType": "iam", "aws:SourceIp": "203.0.113.9"}), identity=p).allowed
    assert not decide("strata:X", PRJ, Context({"strata:PrincipalType": "iam", "aws:SourceIp": "198.51.100.9"}),
                      identity=p).allowed
    assert not decide("strata:X", PRJ, Context({"strata:PrincipalType": "agent", "aws:SourceIp": "203.0.113.9"}),
                      identity=p).allowed


def test_policy_variables_in_resources():
    st = {"Effect": "Allow", "Action": "strata:*", "Resource": f"arn:strata:*:{ORG}:project/${{strata:PrincipalTag/project}}"}
    assert decide("strata:X", PRJ, Context({"strata:PrincipalTag/project": "prj_1"}), identity=[pol(st)]).allowed
    assert not decide("strata:X", PRJ, Context({"strata:PrincipalTag/project": "prj_2"}), identity=[pol(st)]).allowed
    # A missing variable: the resource doesn't match (no accidental wildcard).
    assert not decide("strata:X", PRJ, Context({}), identity=[pol(st)]).allowed
    # A substituted value's * is literal, not a wildcard (no injection through a tag).
    assert not decide("strata:X", PRJ, Context({"strata:PrincipalTag/project": "*"}), identity=[pol(st)]).allowed
    # ${*} is a literal star.
    lit = {"Effect": "Allow", "Action": "strata:*", "Resource": f"arn:strata:*:{ORG}:project/a${{*}}b"}
    assert decide("strata:X", f"arn:strata:x:{ORG}:project/a*b", Context({}), identity=[pol(lit)]).allowed
    assert not decide("strata:X", f"arn:strata:x:{ORG}:project/axxb", Context({}), identity=[pol(lit)]).allowed


# ---- the AWS documentation's examples, as Strata policies --------------------------------------------------

def test_aws_example_deny_unless_mfa():
    """AWS: "Allows ... only when MFA is present" with BoolIfExists aws:MultiFactorAuthPresent false."""
    p = [pol(ALLOW_ALL), pol({"Sid": "DenyKeysWithoutMfa", "Effect": "Deny", "Action": "strata:RevealKeys",
                              "Resource": "*", "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}})]
    assert decide("strata:RevealKeys", PRJ, Context({"aws:MultiFactorAuthPresent": True}), identity=p).allowed
    assert not decide("strata:RevealKeys", PRJ, Context({"aws:MultiFactorAuthPresent": False}), identity=p).allowed
    assert not decide("strata:RevealKeys", PRJ, Context({}), identity=p).allowed   # long-term credential: no key
    assert decide("strata:GetProject", PRJ, Context({}), identity=p).allowed


def test_aws_example_deny_by_source_ip():
    """AWS: "Denies access to AWS based on the source IP" (NotIpAddress with Deny)."""
    p = [pol(ALLOW_ALL), pol({"Effect": "Deny", "Action": "*", "Resource": "*",
                              "Condition": {"NotIpAddress": {"aws:SourceIp": ["192.0.2.0/24", "203.0.113.0/24"]}}})]
    assert decide("strata:GetProject", PRJ, Context({"aws:SourceIp": "203.0.113.5"}), identity=p).allowed
    assert not decide("strata:GetProject", PRJ, Context({"aws:SourceIp": "198.51.100.5"}), identity=p).allowed


def test_aws_example_date_window():
    """AWS: "Allows access within specific dates" (DateGreaterThan and DateLessThan)."""
    p = [pol({"Effect": "Allow", "Action": "strata:*", "Resource": "*",
              "Condition": {"DateGreaterThan": {"aws:CurrentTime": "2026-07-01T00:00:00Z"},
                            "DateLessThan": {"aws:CurrentTime": "2026-12-31T23:59:59Z"}}})]
    assert decide("strata:X", PRJ, Context({"aws:CurrentTime": NOON}), identity=p).allowed
    assert not decide("strata:X", PRJ, Context({"aws:CurrentTime": datetime(2027, 1, 2, tzinfo=UTC)}),
                      identity=p).allowed


def test_aws_example_notaction_deny_everything_but():
    """AWS: "Denies access to all except ..." (Deny with NotAction): only the listed actions remain."""
    p = [pol(ALLOW_ALL), pol({"Effect": "Deny", "NotAction": ["strata:Get*", "strata:List*"], "Resource": "*"})]
    assert decide("strata:GetProject", PRJ, Context({}), identity=p).allowed
    assert not decide("strata:CreateProject", PRJ, Context({}), identity=p).allowed


# ---- managed policies ---------------------------------------------------------------------------------------

def test_managed_policies_allow_exactly_their_level():
    """Each managed policy, evaluated, allows exactly the catalog actions of its role's level: the
    documents say what the role-binding check does."""
    want = {"StrataOwnerAccess": {"viewer", "editor", "owner", "admin", "owner-only"},
            "StrataAdministratorAccess": {"viewer", "editor", "owner", "admin"},
            "StrataDeveloperAccess": {"viewer", "editor"}, "StrataReadOnlyAccess": {"viewer"}}
    for name, levels in want.items():
        for a in C.ACTIONS:
            got = decide(a.iam, PRJ, Context({}), identity=[M.POLICIES[name]]).allowed
            assert got is (a.level in levels), (name, a.name)
    for v in M.views():
        doc, findings = validate(json.dumps(v["document"]), CAT)
        assert doc is not None, (v["name"], [f.view() for f in findings])


def test_every_catalog_action_is_unique_and_valid():
    names = [a.name for a in C.ACTIONS]
    assert len(names) == len(set(names))
    checks = [c for a in C.ACTIONS for c in a.checks]
    assert len(checks) == len(set(checks))
    assert all(a.level in C.LEVEL_ORDER for a in C.ACTIONS)
    md = C.markdown()
    assert all(f"`{a.iam}`" in md for a in C.ACTIONS)


# ---- validation ---------------------------------------------------------------------------------------------

def _errors(text, **kw):
    doc, findings = validate(text if isinstance(text, str) else json.dumps(text, indent=2), CAT, **kw)
    return doc, [f for f in findings if f.severity == "error"], [f for f in findings if f.severity == "warning"]


@pytest.mark.parametrize("doc,code", [
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:Nope", "Resource": "*"}]},
     "unknown_action"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]},
     "other_service"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Permit", "Action": "strata:*", "Resource": "*"}]}, "bad_effect"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*"}]}, "action_xor"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*", "NotAction": "strata:X",
                                              "Resource": "*"}]}, "action_xor"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*"}]}, "missing_resource"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*", "Resource": "arn:aws:s3:::b"}]},
     "bad_resource"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*",
                                              "Resource": "arn:strata:us-east-1:o:table/x"}]}, "unknown_resource_type"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*", "Resource": "*",
                                              "Condition": {"StringEquals": {"aws:Bogus": "x"}}}]},
     "unknown_condition_key"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*", "Resource": "*",
                                              "Condition": {"StringEqualz": {"aws:SourceIp": "x"}}}]}, "unknown_operator"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*", "Resource": "*",
                                              "Condition": {"IpAddress": {"aws:SourceIp": "not-an-ip"}}}]},
     "bad_condition_value"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*", "Resource": "*",
                                              "Condition": {"NumericLessThan": {"aws:SourceIp": "3"}}}]},
     "operator_type_mismatch"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*", "Resource": "*",
                                              "Condition": {"Bool": {"aws:SecureTransport": "yes"}}}]},
     "bad_condition_value"),
    ({"Version": "2012-10-17", "Statement": [{"Sid": "a b", "Effect": "Allow", "Action": "strata:*", "Resource": "*"}]},
     "bad_sid"),
    ({"Version": "2012-10-17", "Statement": [{"Sid": "A", "Effect": "Allow", "Action": "strata:*", "Resource": "*"},
                                             {"Sid": "A", "Effect": "Deny", "Action": "strata:*", "Resource": "*"}]},
     "duplicate_sid"),
    ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "strata:*",
                                              "Resource": "*"}]}, "principal_not_allowed"),
    ({"Version": "2012-10-18", "Statement": []}, "bad_version"),
    ({"Version": "2012-10-17", "Statment": []}, "unknown_element"),
    ({"Version": "2008-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*",
                                              "Resource": "arn:strata:*:${strata:OrgId}:project/*"}]},
     "variables_need_version"),
])
def test_validation_errors(doc, code):
    ok, errs, _ = _errors(doc)
    assert ok is None and code in {e.code for e in errs}, [e.view() for e in errs]


def test_errors_have_line_numbers_and_paths():
    text = '{\n  "Version": "2012-10-17",\n  "Statement": [\n    {"Effect": "Allow",\n     "Action": "strata:Nope",\n     "Resource": "*"}\n  ]\n}'
    _, errs, _ = _errors(text)
    e = next(e for e in errs if e.code == "unknown_action")
    assert e.line == 5 and e.path == "Statement[0].Action"
    _, errs, _ = _errors('{"Version": "2012-10-17",\n "Statement": [}')
    assert errs[0].code == "json" and errs[0].line == 2
    _, errs, _ = _errors('{"Version": "2012-10-17", "Version": "2012-10-17", "Statement": []}')
    assert "duplicate_key" in {e.code for e in errs}


def test_import_mode_warns_about_aws_actions_instead_of_refusing():
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "strata:GetProject"], "Resource": "*"}]}
    ok, errs, warns = _errors(doc, foreign_ok=True)
    assert ok is not None and not errs and any(w.code == "other_service" for w in warns)


def test_warnings_like_access_analyzer():
    _, errs, warns = _errors({"Statement": [{"Effect": "Allow", "Action": "strata:*", "Resource": "*",
                                             "Condition": {"ForAllValues:StringEquals": {"strata:PrincipalType": "x"}}}]})
    assert not errs and {"missing_version", "set_operator_on_single_value"} <= {w.code for w in warns}


def test_operator_parsing():
    assert parse_operator("ForAnyValue:StringLikeIfExists") == ("ForAnyValue", "StringLike", True)
    assert parse_operator("Null") == (None, "Null", False)
    assert parse_operator("NullIfExists") is None or parse_operator("NullIfExists")[1] != "Null"
    assert parse_operator("stringequals") is None   # operator names are case-sensitive
    assert parse_operator("Sometimes:StringEquals") is None


# ---- size and cost (TM-IAM-7) ------------------------------------------------------------------------------

def test_size_and_count_limits():
    big = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": [f"strata:Get{'x' * 10}{i}" for i in range(0)] or "strata:*",
         "Resource": f"arn:strata:*:{ORG}:project/{'p' * 6200}"}]}
    _, errs, _ = _errors(big)
    assert "too_large" in {e.code for e in errs}
    many = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:GetProject", "Resource": "*"}
                                                   for _ in range(51)]}
    _, errs, _ = _errors(many)
    assert "too_many_statements" in {e.code for e in errs}
    cond = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:*", "Resource": "*",
                                                    "Condition": {"StringLike": {"strata:PrincipalName": ["a"] * 201}}}]}
    _, errs, _ = _errors(cond)
    assert {"too_many_condition_values", "too_many_values"} & {e.code for e in errs} or \
        "too_many_condition_values" in {e.code for e in errs}
    _, errs, _ = _errors("[" * 100 + "]" * 100)
    assert errs and errs[0].code == "json"


def test_wildcard_matching_is_never_exponential():
    pat = "*a" * 30 + "b"
    s = "a" * 2000
    t = time.perf_counter()
    assert not glob(pat, s)
    assert time.perf_counter() - t < 0.5
    st = {"Effect": "Allow", "Action": "strata:*", "Resource": "*",
          "Condition": {"StringLike": {"strata:PrincipalName": ["*a" * 30 + "b"] * 50}}}
    t = time.perf_counter()
    assert not decide("strata:X", PRJ, Context({"strata:PrincipalName": "a" * 1000}), identity=[pol(st)]).allowed
    assert time.perf_counter() - t < 2.0


def test_parse_json_positions():
    v, pos, dups = parse_json('{"a": [1, {"b": "c"}]}')
    assert v == {"a": [1, {"b": "c"}]} and pos[("a", 1, "b")] == (1, 17) and not dups


def test_business_hours_with_strata_time_of_day_keys():
    p = [pol(ALLOW_ALL),
         pol({"Sid": "NoDeletesBefore9", "Effect": "Deny", "Action": "strata:Delete*", "Resource": "*",
              "Condition": {"NumericLessThan": {"strata:CurrentHour": "9"}}},
             {"Sid": "NoDeletesFrom18", "Effect": "Deny", "Action": "strata:Delete*", "Resource": "*",
              "Condition": {"NumericGreaterThanEquals": {"strata:CurrentHour": "18"}}},
             {"Sid": "NoDeletesAtWeekends", "Effect": "Deny", "Action": "strata:Delete*", "Resource": "*",
              "Condition": {"StringEquals": {"strata:DayOfWeek": ["Sat", "Sun"]}}}, name="hours")]

    def at(hour, day):
        return Context({"strata:CurrentHour": hour, "strata:DayOfWeek": day})

    assert decide("strata:DeleteProject", PRJ, at(10, "Wed"), identity=p).allowed
    assert decide("strata:DeleteProject", PRJ, at(18, "Wed"), identity=p).deciding.sid == "NoDeletesFrom18"
    assert decide("strata:DeleteProject", PRJ, at(8, "Wed"), identity=p).deciding.sid == "NoDeletesBefore9"
    assert decide("strata:DeleteProject", PRJ, at(10, "Sat"), identity=p).deciding.sid == "NoDeletesAtWeekends"
    assert decide("strata:GetProject", PRJ, at(23, "Sun"), identity=p).allowed
