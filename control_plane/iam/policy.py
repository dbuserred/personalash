"""The IAM policy language, as AWS IAM defines it: parsing, strict validation and evaluation.

Pure: no database, no clock of its own (the caller passes the request context). The same code
validates a policy when an owner saves it, answers the policy simulator, and decides every request.

Grammar (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html):

    {"Version": "2012-10-17", "Id"?: str,
     "Statement": statement | [statement, ...]}
    statement = {"Sid"?: alnum, "Effect": "Allow" | "Deny",
                 "Action" | "NotAction": str | [str],          # service:Action, wildcards * ?
                 "Resource" | "NotResource": str | [str],      # ARNs, wildcards, ${variables}
                 "Condition"?: {Operator: {key: str | [str]}}}

Evaluation follows AWS's documented logic (reference_policies_evaluation-logic.html): a request is
denied by default; an explicit Deny anywhere wins; a guardrail (like an SCP) and a permissions
boundary cap what identity policies allow, and session-style caps (an agent token's or an OAuth
app's policy) narrow it further. See `decide`.

Bounded cost: a policy is at most MAX_POLICY_CHARS characters (whitespace not counted, as IAM
counts managed policies), MAX_STATEMENTS statements, MAX_CONDITION_VALUES condition values, and
wildcard matching is a linear two-pointer match (no regular expressions, no backtracking blow-up).
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime

VERSION = "2012-10-17"
OLD_VERSION = "2008-10-17"
MAX_POLICY_CHARS = 6144          # an IAM customer managed policy, whitespace not counted
MAX_STATEMENTS = 50
MAX_ELEMENT_VALUES = 100         # entries in one Action / Resource list
MAX_CONDITION_OPERATORS = 10     # per statement
MAX_CONDITION_VALUES = 200       # per statement, across operators and keys
MAX_STRING = 1024                # one value

# ---- JSON with positions -----------------------------------------------------------------------------
# json.loads says nothing about where a value is; the console shows errors on their line, and IAM
# rejects duplicate keys, so a small parser records each value's (line, column) by path.


class JsonError(ValueError):
    def __init__(self, msg: str, line: int, col: int):
        super().__init__(msg)
        self.msg, self.line, self.col = msg, line, col


def parse_json(text: str) -> tuple[object, dict, list]:
    """(value, {path: (line, col)}, [duplicate-key paths]). Paths are tuples of keys and indexes."""
    pos: dict = {}
    dups: list = []
    i = 0
    n = len(text)
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def where(k: int) -> tuple[int, int]:
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= k:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1, k - line_starts[lo] + 1

    def ws():
        nonlocal i
        while i < n and text[i] in " \t\r\n":
            i += 1

    def fail(msg: str):
        raise JsonError(msg, *where(min(i, max(n - 1, 0))))

    def value(path, depth):
        nonlocal i
        if depth > 32:
            fail("the JSON is nested too deeply")
        ws()
        if i >= n:
            fail("unexpected end of the document")
        pos[path] = where(i)
        c = text[i]
        if c == "{":
            i += 1
            out = {}
            ws()
            if i < n and text[i] == "}":
                i += 1
                return out
            while True:
                ws()
                if i >= n or text[i] != '"':
                    fail("expected a key in double quotes")
                kpos = i
                k = string()
                ws()
                if i >= n or text[i] != ":":
                    fail("expected ':' after the key")
                i += 1
                if k in out:
                    dups.append((path + (k,), where(kpos)))
                out[k] = value(path + (k,), depth + 1)
                ws()
                if i < n and text[i] == ",":
                    i += 1
                    continue
                if i < n and text[i] == "}":
                    i += 1
                    return out
                fail("expected ',' or '}'")
        if c == "[":
            i += 1
            out = []
            ws()
            if i < n and text[i] == "]":
                i += 1
                return out
            while True:
                out.append(value(path + (len(out),), depth + 1))
                ws()
                if i < n and text[i] == ",":
                    i += 1
                    continue
                if i < n and text[i] == "]":
                    i += 1
                    return out
                fail("expected ',' or ']'")
        if c == '"':
            return string()
        m = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?").match(text, i)
        if m and m.end() > i:
            i = m.end()
            s = m.group(0)
            return float(s) if any(ch in s for ch in ".eE") else int(s)
        for word, v in (("true", True), ("false", False), ("null", None)):
            if text.startswith(word, i):
                i += len(word)
                return v
        fail("unexpected character")

    def string():
        nonlocal i
        start = i
        i += 1
        while i < n:
            c = text[i]
            if c == "\\":
                i += 2
                continue
            if c == '"':
                i += 1
                try:
                    return json.loads(text[start:i])
                except ValueError:
                    i = start
                    fail("invalid string")
            if c in "\r\n":
                fail("a string can't span lines")
            i += 1
        i = start
        fail("unterminated string")

    v = value((), 0)
    ws()
    if i != n:
        fail("unexpected text after the document")
    return v, pos, dups


# ---- findings ---------------------------------------------------------------------------------------

@dataclass
class Finding:
    severity: str      # error | warning
    code: str
    message: str
    path: str = ""
    line: int | None = None
    column: int | None = None

    def view(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v is not None}


def path_str(path: tuple) -> str:
    out = ""
    for p in path:
        out += f"[{p}]" if isinstance(p, int) else (("." if out else "") + str(p))
    return out


# ---- catalog interface -------------------------------------------------------------------------------
# The engine validates against a catalog: which actions, resource types and condition keys exist.

@dataclass(frozen=True)
class KeySpec:
    name: str          # canonical spelling, e.g. aws:SourceIp
    type: str          # String | Arn | Numeric | Date | Bool | IpAddress
    multi: bool = False
    prefix: bool = False  # e.g. strata:PrincipalTag/<key>


@dataclass
class Catalog:
    service: str
    actions: list[str]                    # e.g. ["CreateProject", ...] (no prefix)
    keys: list[KeySpec]
    resource_types: list[str]             # e.g. ["organization", "workspace", "project"]
    arn_prefix: str = "arn:strata:"
    other_services_ok: bool = False       # an AWS policy (session policies) names any service

    def __post_init__(self):
        self._lower = {a.lower(): a for a in self.actions}
        self._keys = {k.name.lower(): k for k in self.keys if not k.prefix}
        self._prefix_keys = [(k.name.lower(), k) for k in self.keys if k.prefix]

    def key(self, name: str) -> KeySpec | None:
        low = name.lower()
        if low in self._keys:
            return self._keys[low]
        for p, k in self._prefix_keys:
            if low.startswith(p) and len(low) > len(p):
                return k
        return None

    def expand(self, pattern: str) -> list[str]:
        """The catalog actions a pattern (without the service prefix) matches."""
        return [a for a in self.actions if glob(pattern.lower(), a.lower())]


# ---- matching ----------------------------------------------------------------------------------------

def glob(pattern: str, s: str) -> bool:
    """`*` any run, `?` one character. Linear-ish two-pointer match (worst case O(len(p)*len(s)),
    never exponential)."""
    p = i = 0
    star = -1
    mark = 0
    while i < len(s):
        if p < len(pattern) and (pattern[p] == "?" or pattern[p] == s[i]):
            p += 1
            i += 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, i
            p += 1
        elif star != -1:
            p = star + 1
            mark += 1
            i = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def arn_parts(s: str) -> list[str]:
    """An ARN's colon-separated parts, the last (the resource) kept whole. AWS ARNs have six
    (arn:partition:service:region:account:resource); Strata's have five
    (arn:strata:<region>:<org-id>:<type>/<id>)."""
    return s.split(":", 4) if s.startswith("arn:strata:") else s.split(":", 5)


def _arn_glob(pattern: str, arn: str) -> bool:
    pp, aa = arn_parts(pattern), arn_parts(arn)
    if len(pp) != len(aa) or len(pp) < 5:
        return _literal_glob(pattern, arn)
    return all(_literal_glob(x, y) for x, y in zip(pp, aa))


_VAR = re.compile(r"\$\{([^}]*)\}")
_SPECIAL = {"*": "*", "?": "?", "$": "$"}


class _Missing(Exception):
    pass


def substitute(value: str, ctx: Context, *, for_glob: bool) -> str:
    """Policy variables: ${aws:username}, ${strata:PrincipalId}, ${key, 'default'}, and ${*} ${?}
    ${$} for the literal characters. A variable whose key isn't in the request makes the element
    not match (raises _Missing), as in IAM."""
    def rep(m):
        inner = m.group(1).strip()
        if inner in _SPECIAL:
            return "\x00" + inner if for_glob else inner
        name, default = inner, None
        if "," in inner:
            name, _, d = inner.partition(",")
            name, d = name.strip(), d.strip()
            if len(d) >= 2 and d[0] == d[-1] == "'":
                default = d[1:-1]
        v = ctx.get(name)
        if v is None or isinstance(v, (list, tuple, set)):
            if default is None:
                raise _Missing(name)
            v = default
        v = _str(v)
        # A value substituted into a pattern matches itself literally (its * and ? aren't wildcards).
        return v.replace("*", "\x00*").replace("?", "\x00?") if for_glob else v

    out = _VAR.sub(rep, value)
    return out


def _literal_glob(pattern: str, s: str) -> bool:
    """glob(), where \x00* and \x00? are literal characters (from ${*} or substituted values)."""
    if "\x00" not in pattern:
        return glob(pattern, s)
    # Tokenize: escaped characters become sentinels that only match themselves.
    toks = []
    i = 0
    while i < len(pattern):
        if pattern[i] == "\x00" and i + 1 < len(pattern):
            toks.append(("lit", pattern[i + 1]))
            i += 2
        else:
            c = pattern[i]
            toks.append(("any", c) if c in "*?" else ("lit", c))
            i += 1
    p = j = 0
    star, mark = -1, 0
    while j < len(s):
        if p < len(toks) and ((toks[p] == ("any", "?")) or (toks[p][0] == "lit" and toks[p][1] == s[j])):
            p += 1
            j += 1
        elif p < len(toks) and toks[p] == ("any", "*"):
            star, mark = p, j
            p += 1
        elif star != -1:
            p = star + 1
            mark += 1
            j = mark
        else:
            return False
    while p < len(toks) and toks[p] == ("any", "*"):
        p += 1
    return p == len(toks)


def _unescape(s: str) -> str:
    return s.replace("\x00", "")


# ---- the request context ----------------------------------------------------------------------------

class Context:
    """Condition keys of one request, case-insensitive by name. Values: str, bool, int/float,
    datetime, or a list (a multi-valued key)."""

    def __init__(self, values: dict | None = None):
        self._v = {}
        for k, v in (values or {}).items():
            if v is not None:
                self._v[k.lower()] = v

    def get(self, name: str):
        return self._v.get(name.lower())

    def has(self, name: str) -> bool:
        return name.lower() in self._v

    def items(self):
        return self._v.items()

    def view(self) -> dict:
        return {k: (_str(v) if not isinstance(v, list) else [_str(x) for x in v]) for k, v in self._v.items()}


def _str(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, datetime):
        return v.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(v)


# ---- condition operators --------------------------------------------------------------------------------

def _date(v) -> datetime | None:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=UTC)
    s = str(v).strip()
    if re.fullmatch(r"\d{1,12}", s):
        return datetime.fromtimestamp(int(s), tz=UTC)
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _num(v) -> float | None:
    if isinstance(v, bool):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _ip(v):
    try:
        return ipaddress.ip_address(str(v).strip())
    except ValueError:
        return None


def _net(v):
    try:
        return ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        return None


def _cmp(f: Callable[[float, float], bool], conv):
    def go(ctx_v, pol_v, _ctx):
        a, b = conv(ctx_v), conv(pol_v)
        return a is not None and b is not None and f(a, b)
    return go


def _str_eq(ci: bool):
    def go(ctx_v, pol_v, ctx):
        a = _str(ctx_v)
        b = substitute(pol_v, ctx, for_glob=False)
        return a.lower() == b.lower() if ci else a == b
    return go


def _str_like(ctx_v, pol_v, ctx):
    return _literal_glob(substitute(pol_v, ctx, for_glob=True), _str(ctx_v))


def _arn_like(ctx_v, pol_v, ctx):
    pat = substitute(pol_v, ctx, for_glob=True)
    a = _str(ctx_v)
    pp, aa = arn_parts(pat), arn_parts(a)
    if len(pp) != len(aa) or len(pp) < 5:
        return False
    return all(_literal_glob(x, y) for x, y in zip(pp, aa))


def _bool(ctx_v, pol_v, _ctx):
    a = _str(ctx_v).lower()
    return a in ("true", "false") and a == str(pol_v).strip().lower()


def _ip_in(ctx_v, pol_v, _ctx):
    a, net = _ip(ctx_v), _net(pol_v)
    return a is not None and net is not None and a.version == net.version and a in net


# (positive operator, negated?, value type). A negated operator is true when no policy value
# matches; it's also true when the key is absent (AWS: "StringNotLike ... and the key is not
# present, the condition is true").
OPERATORS: dict[str, tuple[Callable, bool, str]] = {
    "StringEquals": (_str_eq(False), False, "String"),
    "StringNotEquals": (_str_eq(False), True, "String"),
    "StringEqualsIgnoreCase": (_str_eq(True), False, "String"),
    "StringNotEqualsIgnoreCase": (_str_eq(True), True, "String"),
    "StringLike": (_str_like, False, "String"),
    "StringNotLike": (_str_like, True, "String"),
    "NumericEquals": (_cmp(lambda a, b: a == b, _num), False, "Numeric"),
    "NumericNotEquals": (_cmp(lambda a, b: a == b, _num), True, "Numeric"),
    "NumericLessThan": (_cmp(lambda a, b: a < b, _num), False, "Numeric"),
    "NumericLessThanEquals": (_cmp(lambda a, b: a <= b, _num), False, "Numeric"),
    "NumericGreaterThan": (_cmp(lambda a, b: a > b, _num), False, "Numeric"),
    "NumericGreaterThanEquals": (_cmp(lambda a, b: a >= b, _num), False, "Numeric"),
    "DateEquals": (_cmp(lambda a, b: a == b, _date), False, "Date"),
    "DateNotEquals": (_cmp(lambda a, b: a == b, _date), True, "Date"),
    "DateLessThan": (_cmp(lambda a, b: a < b, _date), False, "Date"),
    "DateLessThanEquals": (_cmp(lambda a, b: a <= b, _date), False, "Date"),
    "DateGreaterThan": (_cmp(lambda a, b: a > b, _date), False, "Date"),
    "DateGreaterThanEquals": (_cmp(lambda a, b: a >= b, _date), False, "Date"),
    "Bool": (_bool, False, "Bool"),
    "IpAddress": (_ip_in, False, "IpAddress"),
    "NotIpAddress": (_ip_in, True, "IpAddress"),
    "ArnEquals": (_arn_like, False, "Arn"),
    "ArnLike": (_arn_like, False, "Arn"),
    "ArnNotEquals": (_arn_like, True, "Arn"),
    "ArnNotLike": (_arn_like, True, "Arn"),
}
OPERATOR_TYPES = {  # which key types an operator may test (IAM Access Analyzer's check)
    "String": {"String", "Arn"}, "Numeric": {"Numeric"}, "Date": {"Date"}, "Bool": {"Bool"},
    "IpAddress": {"IpAddress"}, "Arn": {"Arn", "String"},
}
_OPS_LOWER = {k.lower(): k for k in OPERATORS}


def parse_operator(raw: str) -> tuple[str | None, str, bool] | None:
    """'ForAnyValue:StringLikeIfExists' -> ('ForAnyValue', 'StringLike', True). None if unknown."""
    qual = None
    name = raw
    if ":" in raw:
        q, _, name = raw.partition(":")
        if q.lower() == "forallvalues":
            qual = "ForAllValues"
        elif q.lower() == "foranyvalue":
            qual = "ForAnyValue"
        else:
            return None
    if name.lower() == "null":
        return (qual, "Null", False) if qual is None else None
    if_exists = name.lower().endswith("ifexists")
    base = name[:-8] if if_exists else name
    canon = _OPS_LOWER.get(base.lower())
    if canon is None or canon != base:  # operator names are case-sensitive in IAM
        return None
    return qual, canon, if_exists


def eval_condition_op(op_raw: str, key: str, pol_values: list, ctx: Context) -> bool:
    parsed = parse_operator(op_raw)
    if parsed is None:
        return False  # validation refuses these; fail closed for an Allow (and a Deny: see caller)
    qual, op, if_exists = parsed
    present = ctx.has(key)
    if op == "Null":
        want_absent = any(str(v).strip().lower() == "true" for v in pol_values)
        return (not present) if want_absent else present
    fn, negated, _ = OPERATORS[op]
    raw = ctx.get(key)
    if raw is None:
        if if_exists:
            return True
        if qual == "ForAllValues":
            return True   # an empty set: every (none) value matches (AWS's documented behaviour)
        if qual == "ForAnyValue":
            return False
        return negated
    ctx_values = list(raw) if isinstance(raw, (list, tuple, set)) else [raw]

    def one(v) -> bool:
        hit = any(fn(v, pv, ctx) for pv in pol_values)
        return (not hit) if negated else hit

    try:
        if qual == "ForAllValues":
            return all(one(v) for v in ctx_values)
        if qual == "ForAnyValue":
            return any(one(v) for v in ctx_values)
        if not ctx_values:
            return negated
        # A single-valued operator on a multi-valued key: any value (negated: none) matches.
        if negated:
            return all(one(v) for v in ctx_values)
        return any(one(v) for v in ctx_values)
    except _Missing:
        return False  # a policy variable with no value in the request: the condition doesn't match


# ---- policies -------------------------------------------------------------------------------------------

def _as_list(v) -> list:
    return v if isinstance(v, list) else [v]


@dataclass
class Statement:
    sid: str | None
    effect: str
    actions: list[str] | None
    not_actions: list[str] | None
    resources: list[str] | None
    not_resources: list[str] | None
    conditions: dict
    index: int


@dataclass
class Policy:
    name: str
    statements: list[Statement]
    kind: str = "identity"   # identity | guardrail | boundary | cap | managed
    id: str | None = None

    @classmethod
    def from_doc(cls, name: str, doc: dict, *, kind: str = "identity", id: str | None = None) -> Policy:
        sts = []
        for i, s in enumerate(_as_list(doc.get("Statement") or [])):
            if not isinstance(s, dict):
                continue
            sts.append(Statement(
                sid=s.get("Sid") if isinstance(s.get("Sid"), str) else None, effect=s.get("Effect"),
                actions=_as_list(s["Action"]) if "Action" in s else None,
                not_actions=_as_list(s["NotAction"]) if "NotAction" in s else None,
                resources=_as_list(s["Resource"]) if "Resource" in s else None,
                not_resources=_as_list(s["NotResource"]) if "NotResource" in s else None,
                conditions=s.get("Condition") if isinstance(s.get("Condition"), dict) else {}, index=i))
        return cls(name=name, statements=sts, kind=kind, id=id)


def _action_match(pattern: str, action: str) -> bool:
    if not isinstance(pattern, str):
        return False
    return glob(pattern.lower(), action.lower())  # action names are case-insensitive in IAM


def _resource_match(pattern: str, resource: str, ctx: Context) -> bool:
    if not isinstance(pattern, str):
        return False
    try:
        pat = substitute(pattern, ctx, for_glob=True)
    except _Missing:
        return False
    if pat == "*":
        return True
    return _arn_glob(pat, resource)


def statement_applies(st: Statement, action: str, resource: str, ctx: Context) -> bool:
    if st.actions is not None:
        if not any(_action_match(a, action) for a in st.actions):
            return False
    elif st.not_actions is not None:
        if any(_action_match(a, action) for a in st.not_actions):
            return False
    else:
        return False
    if st.resources is not None:
        if not any(_resource_match(r, resource, ctx) for r in st.resources):
            return False
    elif st.not_resources is not None:
        if any(_resource_match(r, resource, ctx) for r in st.not_resources):
            return False
    # (A statement with neither: a guardrail without Resource covers everything, like an SCP.)
    for op, block in (st.conditions or {}).items():
        if not isinstance(block, dict):
            return False
        for key, vals in block.items():
            if not eval_condition_op(op, key, [v for v in _as_list(vals)], ctx):
                return False
    return True


@dataclass
class Match:
    policy: str
    kind: str
    sid: str | None
    effect: str
    index: int
    policy_id: str | None = None

    def view(self) -> dict:
        return {"policy": self.policy, "policy_id": self.policy_id, "type": self.kind, "sid": self.sid,
                "effect": self.effect, "statement": self.index}

    def label(self) -> str:
        return f"{self.policy}/{self.sid or ('#' + str(self.index))}"


def matches(policies: Iterable[Policy], action: str, resource: str, ctx: Context) -> list[Match]:
    out = []
    for p in policies:
        for st in p.statements:
            if st.effect in ("Allow", "Deny") and statement_applies(st, action, resource, ctx):
                out.append(Match(p.name, p.kind, st.sid, st.effect, st.index, p.id))
    return out


@dataclass
class Decision:
    allowed: bool
    reason: str          # explicit-deny | guardrail-implicit-deny | no-identity-allow | boundary-implicit-deny | cap-implicit-deny | allow
    deciding: Match | None = None
    matched: list[Match] = field(default_factory=list)
    detail: str = ""

    def rule(self) -> str:
        """The `policy` column of the audit row."""
        if self.deciding is not None:
            return f"iam:{self.reason}:{self.deciding.label()}"[:200]
        return f"iam:{self.reason}" + (f":{self.detail}" if self.detail else "")

    def view(self) -> dict:
        return {"decision": "Allow" if self.allowed else "Deny", "reason": self.reason,
                "deciding_statement": self.deciding.view() if self.deciding else None,
                "matched_statements": [m.view() for m in self.matched], "detail": self.detail}


def decide(action: str, resource: str, ctx: Context, *, identity: list[Policy], baseline: Match | None = None,
           guardrails: list[Policy] | None = None, boundary: list[Policy] | None = None,
           caps: list[list[Policy]] | None = None, identity_may_allow: bool = True) -> Decision:
    """AWS's evaluation logic for one request.

    identity   identity policies (customer policies attached to the principal; managed ones too)
    baseline   the principal's role, already evaluated (its managed policy allows this request), or None
    guardrails org guardrails (SCP-like); None when the organization has none (= full access)
    boundary   the principal's permissions boundary policies; None when it has none
    caps       session-style policies (agent token, OAuth app): each list must allow
    identity_may_allow  False: identity policies can only deny here (a delegated agent: the
               person's own policies can't widen what the delegation gives)

    1. An explicit Deny in any of them: denied.
    2. Guardrails present and none allows: denied.
    3. Neither the baseline nor an identity Allow: denied (the default).
    4. A boundary present and none of its statements allows: denied.
    5. A cap present and none of its statements allows: denied.
    """
    sets = [("guardrail", guardrails or []), ("boundary", boundary or []), ("identity", identity)]
    for cap in caps or []:
        sets.append(("cap", cap))
    found: list[Match] = []
    per: dict[int, list[Match]] = {}
    for n, (_, pols) in enumerate(sets):
        per[n] = matches(pols, action, resource, ctx)
        found += per[n]
    if baseline is not None:
        found.append(baseline)
    denies = [m for m in found if m.effect == "Deny"]
    if denies:
        return Decision(False, "explicit-deny", denies[0], found)
    allows = lambda ms: [m for m in ms if m.effect == "Allow"]
    if guardrails is not None and not allows(per[0]):
        return Decision(False, "guardrail-implicit-deny", None, found, "no guardrail allows this action")
    ident = ([baseline] if baseline is not None else []) + (allows(per[2]) if identity_may_allow else [])
    if not ident:
        return Decision(False, "no-identity-allow", None, found, "no identity policy allows this action")
    if boundary is not None and not allows(per[1]):
        return Decision(False, "boundary-implicit-deny", None, found, "outside the permissions boundary")
    for n in range(3, len(sets)):
        if not allows(per[n]):
            return Decision(False, "cap-implicit-deny", None, found, f"the {sets[n][0]} policy doesn't allow it")
    return Decision(True, "allow", ident[0], found)


# ---- validation -------------------------------------------------------------------------------------------

_SID = re.compile(r"^[A-Za-z0-9]*$")
_ACTION = re.compile(r"^([A-Za-z0-9-]+):([A-Za-z0-9*?]+)$")
_TOP = {"Version", "Id", "Statement"}
_ST = {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition", "Principal", "NotPrincipal"}


def packed_size(doc) -> int:
    """Characters without insignificant whitespace (how IAM counts a managed policy)."""
    return len(json.dumps(doc, separators=(",", ":"), ensure_ascii=False))


def validate(text: str, catalog: Catalog, *, kind: str = "identity", max_chars: int = MAX_POLICY_CHARS,
             foreign_ok: bool = False) -> tuple[dict | None, list[Finding]]:
    """Parse and check a policy the way IAM and IAM Access Analyzer do: errors (refused) and
    warnings, each with its path and line. `foreign_ok`: other services' actions are warnings, not
    errors (the import helper, and AWS session policies)."""
    findings: list[Finding] = []
    if not isinstance(text, str) or not text.strip():
        return None, [Finding("error", "empty", "the policy is empty", line=1, column=1)]
    if len(text) > max_chars * 4:
        return None, [Finding("error", "too_large", f"the policy is too long (at most {max_chars} characters)")]
    try:
        doc, pos, dups = parse_json(text)
    except JsonError as exc:
        return None, [Finding("error", "json", f"invalid JSON: {exc.msg}", line=exc.line, column=exc.col)]

    def add(sev, code, msg, path=()):
        lc = pos.get(path)
        while lc is None and path:
            path = path[:-1]
            lc = pos.get(path)
        findings.append(Finding(sev, code, msg, path_str(path), *(lc or (None, None))))

    for p, (ln, col) in dups:
        findings.append(Finding("error", "duplicate_key", f"duplicate key {p[-1]!r}", path_str(p), ln, col))
    if not isinstance(doc, dict):
        add("error", "not_object", "a policy is a JSON object")
        return None, findings
    size = packed_size(doc)
    if size > max_chars:
        add("error", "too_large", f"the policy has {size} characters (whitespace not counted); at most {max_chars}")
    for k in doc:
        if k not in _TOP:
            add("error", "unknown_element", f"unknown top-level element {k!r}", (k,))
    ver = doc.get("Version")
    if ver is None:
        add("warning", "missing_version", f'add "Version": "{VERSION}" (without it, policy variables are not '
                                          "supported)")
    elif ver not in (VERSION, OLD_VERSION):
        add("error", "bad_version", f'Version must be "{VERSION}"', ("Version",))
    if "Id" in doc and not isinstance(doc["Id"], str):
        add("error", "bad_id", "Id must be a string", ("Id",))
    sts = doc.get("Statement")
    if sts is None:
        add("error", "missing_statement", "the policy needs a Statement")
        return (doc if not any(f.severity == "error" for f in findings) else None), findings
    many = isinstance(sts, list)
    items = sts if many else [sts]
    if not items:
        add("warning", "no_statements", "the policy has no statements: it allows nothing", ("Statement",))
    if len(items) > MAX_STATEMENTS:
        add("error", "too_many_statements", f"at most {MAX_STATEMENTS} statements", ("Statement",))
    sids = {}
    uses_vars = False
    for i, st in enumerate(items[:MAX_STATEMENTS]):
        base = ("Statement", i) if many else ("Statement",)
        if not isinstance(st, dict):
            add("error", "bad_statement", "a statement is a JSON object", base)
            continue
        for k in st:
            if k not in _ST:
                add("error", "unknown_element", f"unknown statement element {k!r}", base + (k,))
        if "Principal" in st or "NotPrincipal" in st:
            add("error", "principal_not_allowed", "Principal isn't allowed here: this policy is attached to "
                                                  "identities (an identity-based policy)", base)
        sid = st.get("Sid")
        if sid is not None:
            if not isinstance(sid, str) or not _SID.match(sid):
                add("error", "bad_sid", "Sid may hold only letters and digits", base + ("Sid",))
            elif sid in sids:
                add("error", "duplicate_sid", f"Sid {sid!r} is used twice", base + ("Sid",))
            else:
                sids[sid] = i
        eff = st.get("Effect")
        if eff not in ("Allow", "Deny"):
            add("error", "bad_effect", 'Effect must be "Allow" or "Deny"', base + ("Effect",) if "Effect" in st else base)
        has_a, has_na = "Action" in st, "NotAction" in st
        if has_a == has_na:
            add("error", "action_xor", "a statement needs exactly one of Action or NotAction", base)
        for el in ("Action", "NotAction"):
            if el in st:
                _check_actions(st[el], base + (el,), catalog, add, foreign_ok)
        has_r, has_nr = "Resource" in st, "NotResource" in st
        if has_r and has_nr:
            add("error", "resource_xor", "a statement can't have both Resource and NotResource", base)
        elif not has_r and not has_nr and kind != "guardrail":
            add("error", "missing_resource", 'a statement needs Resource (use "*" for every resource)', base)
        for el in ("Resource", "NotResource"):
            if el in st:
                uses_vars |= _check_resources(st[el], base + (el,), catalog, add, foreign_ok)
        if "Condition" in st:
            uses_vars |= _check_conditions(st["Condition"], base + ("Condition",), catalog, add, foreign_ok)
        if eff == "Allow" and has_na and has_nr:
            add("warning", "broad_allow", "Allow with NotAction and NotResource allows almost everything", base)
    if uses_vars and ver == OLD_VERSION:
        add("error", "variables_need_version", f'policy variables need "Version": "{VERSION}"', ("Version",))
    ok = not any(f.severity == "error" for f in findings)
    return (doc if ok else None), findings


def _strings(v, path, add, what) -> list[tuple[str, tuple]]:
    if isinstance(v, str):
        return [(v, path)]
    if isinstance(v, list):
        if not v:
            add("error", "empty_list", f"{what} can't be an empty list", path)
        if len(v) > MAX_ELEMENT_VALUES:
            add("error", "too_many_values", f"at most {MAX_ELEMENT_VALUES} entries in {what}", path)
        out = []
        for j, x in enumerate(v[:MAX_ELEMENT_VALUES]):
            if isinstance(x, str):
                out.append((x, path + (j,)))
            else:
                add("error", "not_string", f"{what} entries must be strings", path + (j,))
        return out
    add("error", "not_string", f"{what} must be a string or a list of strings", path)
    return []


def _check_actions(v, path, catalog: Catalog, add, foreign_ok: bool) -> None:
    for a, p in _strings(v, path, add, "Action"):
        if a == "*":
            continue
        if len(a) > MAX_STRING:
            add("error", "too_long", "the action is too long", p)
            continue
        m = _ACTION.match(a)
        if not m:
            example = "s3:GetObject" if catalog.other_services_ok else f"{catalog.service}:GetProject"
            add("error", "bad_action", f"{a!r} isn't an action: write service:Action, e.g. {example}", p)
            continue
        svc, name = m.group(1), m.group(2)
        if svc.lower() != catalog.service:
            if catalog.other_services_ok:
                continue
            add("warning" if foreign_ok else "error", "other_service",
                f"{a} is an action of {svc}, not of {catalog.service}: it never applies here", p)
            continue
        if svc != catalog.service:
            add("warning", "service_case", f"write the service prefix in lower case: {catalog.service}:", p)
        if not catalog.expand(name):
            add("error", "unknown_action", f"{a} matches no {catalog.service} action", p)


_RES_VAR_OK = re.compile(r"^[^\s]*$")


def _check_resources(v, path, catalog: Catalog, add, foreign_ok: bool) -> bool:
    uses = False
    for r, p in _strings(v, path, add, "Resource"):
        uses |= "${" in r
        if r == "*":
            continue
        if len(r) > MAX_STRING or not _RES_VAR_OK.match(r):
            add("error", "bad_resource", "a resource is an ARN without spaces", p)
            continue
        if _VAR.sub("", r).count("${"):
            add("error", "bad_variable", "an unclosed ${ in the resource", p)
        if catalog.other_services_ok and r.startswith("arn:"):
            continue
        if not r.startswith(catalog.arn_prefix):
            if r.startswith("arn:") and foreign_ok:
                add("warning", "other_service", f"{r[:60]} isn't a {catalog.service} resource: it never applies here", p)
            else:
                add("error", "bad_resource", f"a {catalog.service} resource ARN starts {catalog.arn_prefix} "
                                             f"(e.g. {catalog.arn_prefix}<region>:<org-id>:project/<project-id>)", p)
            continue
        parts = r.split(":", 4)
        if len(parts) != 5:
            add("error", "bad_resource", "a Strata ARN has five parts: arn:strata:<region>:<org-id>:<type>/<id>", p)
            continue
        rest = parts[4]
        rtype = re.split(r"[/:]", rest, maxsplit=1)[0]
        if rtype and "*" not in rtype and "?" not in rtype and "${" not in rtype \
                and rtype not in catalog.resource_types:
            add("error", "unknown_resource_type",
                f"unknown resource type {rtype!r}; use one of {', '.join(catalog.resource_types)}", p)
    return uses


def _check_conditions(cond, path, catalog: Catalog, add, foreign_ok: bool) -> bool:
    uses = False
    if not isinstance(cond, dict):
        add("error", "bad_condition", "Condition is an object: {Operator: {key: value}}", path)
        return False
    if len(cond) > MAX_CONDITION_OPERATORS:
        add("error", "too_many_conditions", f"at most {MAX_CONDITION_OPERATORS} condition operators", path)
    total = 0
    for op, block in cond.items():
        p = path + (op,)
        parsed = parse_operator(op)
        if parsed is None:
            add("error", "unknown_operator", f"unknown condition operator {op!r}", p)
            continue
        qual, base, _ = parsed
        if not isinstance(block, dict) or not block:
            add("error", "bad_condition", f"{op} needs an object of condition keys", p)
            continue
        for key, vals in block.items():
            kp = p + (key,)
            values = _as_list(vals)
            if not values or any(not isinstance(x, (str, bool, int, float)) or x is None for x in values):
                add("error", "bad_condition_value", "condition values are strings (or a list of strings)", kp)
                continue
            total += len(values)
            spec = catalog.key(key)
            if spec is None:
                if catalog.other_services_ok and ":" in key:
                    continue
                svc = key.split(":", 1)[0].lower() if ":" in key else ""
                if foreign_ok and svc not in ("aws", catalog.service):
                    add("warning", "other_service", f"{key} is another service's condition key: it never applies here", kp)
                else:
                    add("error", "unknown_condition_key", f"{key} isn't a condition key Strata evaluates", kp)
                continue
            if base == "Null":
                if any(str(x).lower() not in ("true", "false") for x in values):
                    add("error", "bad_condition_value", 'Null takes "true" or "false"', kp)
                continue
            _, _, optype = OPERATORS[base]
            if spec.type not in OPERATOR_TYPES[optype]:
                add("error", "operator_type_mismatch",
                    f"{base} doesn't apply to {spec.name} (a {spec.type} key)", kp)
                continue
            if qual and not spec.multi:
                add("warning", "set_operator_on_single_value",
                    f"{qual}: is for multi-valued keys; {spec.name} has one value (ForAllValues with a "
                    "missing key is always true)", kp)
            if spec.multi and not qual and base not in ("Null",):
                add("warning", "multi_value_without_set_operator",
                    f"{spec.name} can have several values: use ForAnyValue: or ForAllValues:", kp)
            for x in values:
                s = str(x)
                uses |= "${" in s
                if len(s) > MAX_STRING:
                    add("error", "too_long", "the condition value is too long", kp)
                elif optype == "IpAddress" and _net(s) is None:
                    add("error", "bad_condition_value", f"{s!r} isn't an IP address or CIDR range", kp)
                elif optype == "Numeric" and _num(s) is None:
                    add("error", "bad_condition_value", f"{s!r} isn't a number", kp)
                elif optype == "Date" and _date(s) is None:
                    add("error", "bad_condition_value", f"{s!r} isn't a date (ISO 8601 or epoch seconds)", kp)
                elif optype == "Bool" and s.lower() not in ("true", "false"):
                    add("error", "bad_condition_value", 'Bool takes "true" or "false"', kp)
    if total > MAX_CONDITION_VALUES:
        add("error", "too_many_condition_values", f"at most {MAX_CONDITION_VALUES} condition values in a statement",
            path)
    return uses
