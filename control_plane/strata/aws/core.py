"""A project's connection to its owner's own AWS account, by cross-account role assumption.

Nothing long-lived is stored: Strata's API pods have an AWS identity of their own (IRSA) that may
only call sts:AssumeRole and sts:TagSession on roles named `StrataAccess-*`. A customer creates such
a role (the CloudFormation template below) trusting that identity, on the condition that the call
carries the project's ExternalId (generated here, never chosen by the customer) and is tagged with
the project's ID. Each use assumes the role for 900 seconds, as RoleSessionName
`strata-<account id>`, with session tags `strata-project` and `strata-user`, and the project's
optional session policy (which can only restrict). The credentials stay in this process's memory,
keyed by project, person, role and policy, until shortly before they expire; they are never written
anywhere, logged, or returned to a browser.

Calls go to standard AWS endpoints only: the region must be a real one of the partition, a tenant
can't give an endpoint URL, and `ignore_configured_endpoint_urls` keeps environment or config-file
endpoint overrides out too (TM-AWS-6).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import threading
import time
from datetime import date, datetime
from decimal import Decimal

from ... import errors
from . import catalog

ROLE_PREFIX = "StrataAccess-"
ROLE_ARN = re.compile(r"^arn:(aws|aws-us-gov|aws-cn):iam::(\d{12}):role/(StrataAccess-[A-Za-z0-9+=,.@_-]{1,51})$")
DURATION_S = 900
CACHE_MARGIN_S = 120          # a cached credential is dropped this long before it expires
MAX_OUTPUT_BYTES = 1_000_000  # of one call's JSON result
MAX_ITEMS = 1000              # items a paginated call collects
MAX_GET_BYTES = 5 * 1024 ** 2   # s3 get-object
MAX_PUT_BYTES = 5 * 1024 ** 2   # s3 put-object
MAX_INVOKE_PAYLOAD = 256 * 1024
MAX_INVOKE_RESULT = 1024 ** 2
MAX_IMPORT_BYTES = 25 * 1024 ** 2
SESSION_POLICY_CHARS = 2048   # AWS's limit for an inline session policy
CUSTOM_POLICY_CHARS = 10_240  # an inline role policy's limit


# ---- names and validation ---------------------------------------------------------------------------

def new_external_id() -> str:
    return "strata-" + secrets.token_hex(20)


def parse_role_arn(arn: str, partitions: tuple[str, ...]) -> tuple[str, str, str]:
    """(partition, account id, role name), or InvalidRequest. The name must start StrataAccess-:
    Strata's own identity may assume nothing else."""
    m = ROLE_ARN.match((arn or "").strip())
    if not m:
        raise errors.InvalidRequest(
            "that isn't a role ARN Strata can use",
            next_step="Paste the ARN the CloudFormation stack output, e.g. "
                      "arn:aws:iam::123456789012:role/StrataAccess-myproject. The role's name must start "
                      "with StrataAccess- and it can't have a path.")
    if m.group(1) not in partitions:
        raise errors.InvalidRequest(f"this server doesn't connect to the {m.group(1)} partition",
                                    next_step="Use a role in a standard AWS account.")
    return m.group(1), m.group(2), m.group(3)


def session_name(account_id: str) -> str:
    """RoleSessionName: strata-<the Strata account>, so the customer's CloudTrail shows who."""
    return ("strata-" + re.sub(r"[^\w+=,.@-]", "-", account_id or "unknown"))[:64]


def check_policy(text: str | None, limit: int, what: str) -> str | None:
    if text is None or not str(text).strip():
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        raise errors.InvalidRequest(f"the {what} isn't valid JSON") from None
    if not isinstance(doc, dict) or "Statement" not in doc:
        raise errors.InvalidRequest(f"the {what} must be an IAM policy document (with Version and Statement)")
    packed = json.dumps(doc, separators=(",", ":"))
    if len(packed) > limit:
        raise errors.InvalidRequest(f"the {what} is too long ({len(packed)} characters; at most {limit})")
    return packed


def check_region(region: str, partition: str, allowed: list | None = None) -> str:
    region = (region or "").strip()
    if region not in catalog.regions(partition):
        raise errors.InvalidRequest(f"unknown region {region[:40]!r}",
                                    next_step="Use a real AWS region, e.g. us-east-1.")
    if allowed and region not in allowed:
        raise errors.Forbidden(f"region {region} isn't enabled for this project",
                               next_step="An owner adds it in Settings, Integrations, AWS.")
    return region


# ---- the trust policy and the CloudFormation template --------------------------------------------------

def trust_policy(principal: str, external_id: str, project_id: str) -> dict:
    """What the customer's role must trust: Strata's identity, only with this project's ExternalId
    (confused-deputy protection), and only for sessions tagged with this project's ID."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "StrataAssumeRole", "Effect": "Allow", "Principal": {"AWS": principal or "<Strata's role ARN>"},
             "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": external_id}}},
            {"Sid": "StrataSessionTags", "Effect": "Allow", "Principal": {"AWS": principal or "<Strata's role ARN>"},
             "Action": "sts:TagSession",
             "Condition": {"StringEquals": {"aws:RequestTag/strata-project": project_id},
                           "ForAllValues:StringEquals": {"aws:TagKeys": ["strata-project", "strata-user"]}}},
        ],
    }


PRESETS = {"readonly": "ReadOnlyAccess", "poweruser": "PowerUserAccess"}
# The Functions preset has no account-wide managed policy: only strata/functions' execution roles and
# the permissions on this project's strata-<short>-* functions, log groups, rules and secret (what
# IAM can scope to them; lambda:ListFunctions and lambda:GetAccountSettings take "*"), so one AWS
# account can serve several projects without one reading another's functions (TM-AWS-11).
NARROW_PRESETS = frozenset({"functions"})
# The template's optional PermissionsBoundary parameter: empty, or a managed policy's ARN.
BOUNDARY_PATTERN = r"^$|^arn:aws(-us-gov|-cn)?:iam::(aws|\d{12}):policy/[A-Za-z0-9+=,.@_/-]{1,512}$"


def template(principal: str, external_id: str, project_id: str, project_name: str, preset: str,
             custom_policy: str | None, functions: bool = False) -> dict:
    """A CloudFormation template (JSON) that creates the role: named StrataAccess-<project>, the
    trust policy above, and the permissions the customer picked."""
    suffix = re.sub(r"[^A-Za-z0-9+=,.@_-]", "-", project_name or project_id)[:51] or project_id[:51]
    role = {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "RoleName": {"Fn::Sub": ROLE_PREFIX + "${RoleNameSuffix}"},
            "Description": f"Strata project {project_id} (assumed with its ExternalId, 15-minute sessions)",
            "MaxSessionDuration": 3600,
            "AssumeRolePolicyDocument": trust_policy(principal, external_id, project_id),
            "Tags": [{"Key": "strata-project", "Value": project_id}],
            # Optional: the customer's own permissions boundary caps the role whatever it is given.
            "PermissionsBoundary": {"Fn::If": ["HasPermissionsBoundary", {"Ref": "PermissionsBoundary"},
                                               {"Ref": "AWS::NoValue"}]},
        },
    }
    if preset in PRESETS:
        role["Properties"]["ManagedPolicyArns"] = [{"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/" + PRESETS[preset]}]
    elif preset in NARROW_PRESETS:
        pass  # add_to_template below gives it its project-scoped permissions
    else:
        role["Properties"]["Policies"] = [{"PolicyName": "StrataAccess", "PolicyDocument": json.loads(custom_policy or
                                           '{"Version": "2012-10-17", "Statement": []}')}]
    doc = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": f"A role Strata may assume for project {project_id}, only with its ExternalId.",
        "Parameters": {"RoleNameSuffix": {"Type": "String", "Default": suffix, "AllowedPattern": "[A-Za-z0-9+=,.@_-]{1,51}",
                                          "Description": "The role is named StrataAccess-<this>."},
                       "PermissionsBoundary": {
                           "Type": "String", "Default": "",
                           "AllowedPattern": BOUNDARY_PATTERN,
                           "Description": "Optional: the ARN of your own managed policy to set as the role's "
                                          "permissions boundary. Strata can then never do more than it allows, "
                                          "whatever the role's policies say."}},
        "Conditions": {"HasPermissionsBoundary": {"Fn::Not": [{"Fn::Equals": [{"Ref": "PermissionsBoundary"}, ""]}]}},
        "Resources": {"StrataAccessRole": role},
        "Outputs": {"RoleArn": {"Description": "Paste this into Strata (Settings, Integrations, AWS).",
                                "Value": {"Fn::GetAtt": ["StrataAccessRole", "Arn"]}}},
    }
    if functions or preset == "functions":
        from ..functions.core import add_to_template

        add_to_template(doc, project_id)
    return doc


# ---- clients (tests replace these two) ---------------------------------------------------------------

def _config():
    from botocore.config import Config

    # ignore_configured_endpoint_urls: AWS_ENDPOINT_URL* and config-file endpoints never apply.
    return Config(retries={"max_attempts": 2, "mode": "standard"}, connect_timeout=5, read_timeout=20,
                  ignore_configured_endpoint_urls=True, user_agent_extra="strata")


def base_client(service: str, region: str):
    """A client as Strata's own identity (in EKS, the API pods' IRSA role)."""
    import boto3

    return boto3.session.Session().client(service, region_name=region, config=_config())


def tenant_client(creds: dict, service: str, region: str):
    """A client with an assumed role's credentials, on the service's standard endpoint."""
    import boto3

    s = boto3.session.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                              aws_session_token=creds["SessionToken"])
    return s.client(service, region_name=region, config=_config())


# ---- assuming the role ----------------------------------------------------------------------------------

class _Cache:
    """Assumed-role credentials in memory, keyed by project, person, role, ExternalId and session
    policy: a changed connection, or another person, never reuses a credential (TM-AWS-8)."""

    def __init__(self):
        self.d: dict[tuple, tuple[float, dict]] = {}
        self.lock = threading.Lock()

    def get(self, key):
        with self.lock:
            hit = self.d.get(key)
            if hit and hit[0] > time.monotonic():
                return hit[1]
            self.d.pop(key, None)
            return None

    def put(self, key, creds: dict, expires_in: float):
        with self.lock:
            if len(self.d) > 2000:  # bounded: drop the expired, then the oldest
                now = time.monotonic()
                for k in [k for k, v in self.d.items() if v[0] <= now] or list(self.d)[:500]:
                    self.d.pop(k, None)
            self.d[key] = (time.monotonic() + expires_in, creds)

    def drop_project(self, project_id: str):
        with self.lock:
            for k in [k for k in self.d if k[0] == project_id]:
                self.d.pop(k, None)

    def clear(self):
        with self.lock:
            self.d.clear()


cache = _Cache()


def owned(db, project_id: str, tenant_id: str | None = None):
    """The project's AWS connection, only while it belongs to the project's current tenant. A
    connection is its creator's: a project transferred to another tenant (transfers.py) loses it,
    and one left behind by an older transfer is never used by the new owner (it is the old
    owner's AWS account and role)."""
    from ...models import Project, StrataAwsConnection

    c = db.get(StrataAwsConnection, project_id)
    if c is None:
        return None
    if tenant_id is None:
        proj = db.get(Project, project_id)
        tenant_id = proj.tenant_id if proj is not None else None
    return c if c.tenant_id == tenant_id else None


def sts_region(settings) -> str:
    r = getattr(settings, "aws_sts_region", "") or ""
    if r:
        return r
    return settings.region if any(settings.region in v for v in catalog.REGIONS.values()) else "us-east-1"


def _client_error(exc) -> tuple[str, str]:
    err = getattr(exc, "response", {}).get("Error", {}) or {}
    return str(err.get("Code") or "Error")[:80], str(err.get("Message") or "")[:300]


def assume(settings, conn, *, account_id: str, principal_id: str, fresh: bool = False) -> dict:
    """Credentials for `conn`'s role, for this person. `fresh`: not from (or into) the cache (the
    console sign-in wants a full 15 minutes)."""
    if not conn.role_arn:
        raise errors.Conflict("no AWS role is connected to this project",
                              next_step="An owner connects one in Settings, Integrations, AWS.")
    key = (conn.project_id, principal_id, conn.role_arn, conn.external_id,
           hashlib.sha256((conn.session_policy or "").encode()).hexdigest())
    if not fresh:
        hit = cache.get(key)
        if hit is not None:
            return hit
    from botocore.exceptions import BotoCoreError, ClientError

    params = {"RoleArn": conn.role_arn, "RoleSessionName": session_name(account_id), "ExternalId": conn.external_id,
              "DurationSeconds": DURATION_S,
              "Tags": [{"Key": "strata-project", "Value": conn.project_id},
                       {"Key": "strata-user", "Value": (account_id or "unknown")[:256]}]}
    if conn.session_policy:
        params["Policy"] = conn.session_policy
    try:
        out = base_client("sts", sts_region(settings)).assume_role(**params)
    except ClientError as exc:
        code, _ = _client_error(exc)
        # The same answer whether the role doesn't exist, trusts someone else, or wants another
        # ExternalId: nothing here helps probe another customer's roles (TM-AWS-5).
        raise errors.Forbidden(f"Strata couldn't assume the role ({code})",
                               next_step="Check the role's trust policy: it must trust Strata's role with this "
                                         "project's ExternalId (use the CloudFormation template).",
                               aws_error=code) from None
    except BotoCoreError:
        raise errors.Unavailable("AWS STS couldn't be reached", retry_after=10,
                                 next_step="An operator checks the API pods' AWS identity.") from None
    c = out["Credentials"]
    creds = {"AccessKeyId": c["AccessKeyId"], "SecretAccessKey": c["SecretAccessKey"], "SessionToken": c["SessionToken"]}
    exp = c.get("Expiration")
    left = DURATION_S
    if isinstance(exp, datetime):
        from ... import clock

        left = max(0.0, (exp - clock.now()).total_seconds()) if exp.tzinfo else DURATION_S
        left = min(left, DURATION_S)
    if not fresh and left > CACHE_MARGIN_S:
        cache.put(key, creds, left - CACHE_MARGIN_S)
    return creds


def verify(settings, conn, *, account_id: str, principal_id: str) -> dict:
    """Assume the role and ask who it is: the account must be the ARN's."""
    from botocore.exceptions import BotoCoreError, ClientError

    cache.drop_project(conn.project_id)
    creds = assume(settings, conn, account_id=account_id, principal_id=principal_id, fresh=True)
    try:
        who = tenant_client(creds, "sts", sts_region(settings)).get_caller_identity()
    except (ClientError, BotoCoreError):
        raise errors.Forbidden("the role was assumed but sts:GetCallerIdentity failed") from None
    _, acct, name = parse_role_arn(conn.role_arn, ("aws", "aws-us-gov", "aws-cn"))
    if who.get("Account") != acct or f"assumed-role/{name}/" not in str(who.get("Arn")):
        raise errors.Forbidden("the role's identity doesn't match its ARN")
    return {"account": who["Account"], "arn": who["Arn"], "user_id": who.get("UserId")}


# ---- calling an operation ----------------------------------------------------------------------------

def _jsonable(v, depth=0):
    if depth > 40:
        return "…"
    if isinstance(v, dict):
        return {str(k): _jsonable(x, depth + 1) for k, x in v.items() if k != "ResponseMetadata"}
    if isinstance(v, (list, tuple)):
        return [_jsonable(x, depth + 1) for x in v]
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    if isinstance(v, Decimal):
        return int(v) if v == v.to_integral_value() else float(v)
    if isinstance(v, (bytes, bytearray)):
        try:
            return bytes(v).decode("utf-8")
        except UnicodeDecodeError:
            return "base64:" + base64.b64encode(bytes(v)).decode()
    if hasattr(v, "read"):  # a stream we didn't read
        return "<stream>"
    return v


MASK = "******** (hidden: --reveal shows it)"


def _empty(x) -> bool:
    return x is None or x == "" or x == [] or x == {}


def mask(v, found: set, parent: str = ""):
    """Replace secret-holding fields' values with a mask; names them in `found` (catalog.SENSITIVE
    by name, any case; catalog.SENSITIVE_IN by name under a parent; the values of the environment
    maps and lists in catalog.ENV_FIELDS, keeping their names; an SSM SecureString's Value)."""
    if isinstance(v, dict):
        out = {}
        secure = str(v.get("Type") or v.get("type") or "") == "SecureString"
        for k, x in v.items():
            key = str(k)
            if _empty(x):
                out[k] = x
            elif key.lower() in catalog.SENSITIVE_LOWER or (parent, key) in catalog.SENSITIVE_IN \
                    or (secure and key in ("Value", "value")):
                found.add(f"{parent}.{key}" if (parent, key) in catalog.SENSITIVE_IN else key)
                out[k] = MASK
            elif (parent, key) in catalog.ENV_FIELDS or (None, key) in catalog.ENV_FIELDS:
                found.add(f"{parent}.{key}" if parent else key)
                out[k] = _mask_env(x)
            else:
                out[k] = mask(x, found, key)
        return out
    if isinstance(v, list):
        return [mask(x, found, parent) for x in v]
    return v


def _mask_env(x):
    """An environment: {NAME: value} or [{name, value}, ...]; the names stay, the values don't."""
    if isinstance(x, dict):
        return {k: MASK for k in x}
    if isinstance(x, list):
        return [{k: (MASK if str(k).lower() == "value" and not _empty(val) else val) for k, val in item.items()}
                if isinstance(item, dict) else MASK for item in x]
    return MASK


def _bounded(result) -> tuple[object, bool]:
    text = json.dumps(result, default=str)
    if len(text) <= MAX_OUTPUT_BYTES:
        return result, False
    # Cut the longest list until it fits.
    if isinstance(result, dict):
        lists = sorted(((k, v) for k, v in result.items() if isinstance(v, list)), key=lambda kv: -len(kv[1]))
        if lists:
            k, items = lists[0]
            lo, hi = 0, len(items)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if len(json.dumps({**result, k: items[:mid]}, default=str)) <= MAX_OUTPUT_BYTES:
                    lo = mid
                else:
                    hi = mid - 1
            return {**result, k: items[:lo]}, True
    return {"note": "the result was too large to show"}, True


def _value(shape, raw: str):
    t = shape.type_name
    try:
        if t in ("integer", "long"):
            return int(raw)
        if t in ("float", "double"):
            return float(raw)
        if t == "boolean":
            if raw.lower() not in ("true", "false"):
                raise ValueError
            return raw.lower() == "true"
        if t in ("structure", "map"):
            v = json.loads(raw)
            if not isinstance(v, dict):
                raise ValueError
            return v
        if t == "list":
            if raw.strip().startswith("["):
                return json.loads(raw)
            member = shape.member
            return [_value(member, x) for x in raw.split(",")] if member.type_name != "structure" else json.loads(raw)
        if t == "blob":
            return raw.encode()
        return raw
    except (ValueError, TypeError):
        raise errors.InvalidRequest(f"{raw[:60]!r} isn't a valid {t}") from None


def parse_args(op_model, args: list[str]) -> dict:
    """AWS CLI-style `--kebab-name value` pairs into the operation's parameters."""
    from botocore import xform_name

    members = op_model.input_shape.members if op_model.input_shape is not None else {}
    by_flag = {xform_name(name, "-"): name for name in members}
    by_flag.update({name.lower(): name for name in members})
    out: dict = {}
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("--") or len(a) < 3:
            raise errors.InvalidRequest(f"unexpected argument {a[:60]!r}", next_step="Parameters are --name value.")
        flag = a[2:]
        name = by_flag.get(flag) or by_flag.get(flag.lower())
        if name is None:
            known = ", ".join("--" + xform_name(n, "-") for n in list(members)[:25])
            raise errors.InvalidRequest(f"unknown parameter --{flag[:60]}", next_step=f"Parameters: {known or 'none'}.")
        shape = members[name]
        if i + 1 >= len(args) or (args[i + 1].startswith("--") and shape.type_name != "string"):
            if shape.type_name == "boolean":
                out[name] = True
                i += 1
                continue
            raise errors.InvalidRequest(f"--{flag} needs a value")
        out[name] = _value(shape, args[i + 1])
        i += 2
    return out


def _s3_uri(uri: str) -> tuple[str, str]:
    m = re.match(r"^s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?:/(.*))?$", uri or "")
    if not m:
        raise errors.InvalidRequest(f"not an s3:// address: {uri[:80]!r}", next_step="Use s3://bucket/prefix.")
    return m.group(1), m.group(2) or ""


def call(settings, conn, creds: dict, service: str, operation: str, *, args: list[str] | None = None,
         params: dict | None = None, region: str | None = None, max_items: int = MAX_ITEMS,
         body: bytes | None = None, reveal: bool = False, scope=None) -> dict:
    """One AWS operation with the assumed role. The caller has checked the allow-list and access.
    `scope` (confine.Scope): Lambda and CloudWatch Logs operations reach the project's own
    functions only (aws/confine.py)."""
    from . import confine
    from botocore import xform_name
    from botocore.exceptions import BotoCoreError, ClientError, ParamValidationError, UnknownServiceError

    region = check_region(region or conn.default_region, conn.partition, conn.regions or None)
    max_items = max(1, min(int(max_items or MAX_ITEMS), MAX_ITEMS))
    try:
        client = tenant_client(creds, service, region)
    except UnknownServiceError:
        raise errors.InvalidRequest(f"unknown AWS service {service!r}") from None
    meta: dict = {"service": service, "operation": operation, "region": region}
    try:
        if service == "s3" and operation == "ls":
            target = (args or [None])[0] if args else None
            if not target:
                out = client.list_buckets()
                result = {"Buckets": [{"Name": b["Name"], "CreationDate": b.get("CreationDate")}
                                      for b in out.get("Buckets", [])]}
            else:
                bucket, prefix = _s3_uri(target)
                kw = {"Bucket": bucket, "Prefix": prefix, "Delimiter": "/"}
                if conn.account_id:
                    kw["ExpectedBucketOwner"] = conn.account_id
                pages = client.get_paginator("list_objects_v2").paginate(
                    **kw, PaginationConfig={"MaxItems": max_items}).build_full_result()
                result = {"CommonPrefixes": [p["Prefix"] for p in pages.get("CommonPrefixes", [])],
                          "Contents": [{"Key": o["Key"], "Size": o.get("Size"), "LastModified": o.get("LastModified")}
                                       for o in pages.get("Contents", [])]}
                if pages.get("NextToken"):
                    meta["truncated"] = True
            return _finish(meta, result, reveal)
        names = {xform_name(o, "-"): o for o in client.meta.service_model.operation_names}
        op = names.get(operation)
        if op is None:
            raise errors.InvalidRequest(f"{service} has no operation {operation!r}")
        op_model = client.meta.service_model.operation_model(op)
        p = dict(params or {})
        if args:
            p.update(parse_args(op_model, args))
        if op_model.input_shape is not None:
            from botocore.validate import validate_parameters

            # Before anything else: only the operation's own parameters, of the right types (an
            # endpoint_url or the like isn't a parameter at all) (TM-AWS-6).
            validate_parameters(p, op_model.input_shape)
        elif p:
            raise errors.InvalidRequest(f"{service} {operation} takes no parameters")
        if scope is not None:
            p = confine.check(service, operation, p, scope, read_only=not catalog.mutating(service, operation))
        py = xform_name(op)
        if service == "s3" and operation == "put-object":
            if body is None:
                raise errors.InvalidRequest("put-object needs a file", next_step="Attach one: the terminal asks for it.")
            if len(body) > MAX_PUT_BYTES:
                raise errors.InvalidRequest(f"files up to {MAX_PUT_BYTES // 1024 ** 2} MB here")
            p["Body"] = body
        if service == "s3" and operation in ("get-object", "put-object", "head-object", "list-objects-v2") \
                and conn.account_id and "ExpectedBucketOwner" not in p:
            p["ExpectedBucketOwner"] = conn.account_id
        if service == "lambda" and operation == "invoke":
            payload = p.get("Payload", b"")
            if len(payload) > MAX_INVOKE_PAYLOAD:
                raise errors.InvalidRequest(f"payloads up to {MAX_INVOKE_PAYLOAD // 1024} KB here")
        if service == "s3" and operation == "get-object":
            out = client.get_object(**p)
            size = int(out.get("ContentLength") or 0)
            stream = out.pop("Body")
            if size > MAX_GET_BYTES:
                stream.close()
                raise errors.InvalidRequest(f"the object is {size} bytes; at most {MAX_GET_BYTES // 1024 ** 2} MB here")
            data = stream.read(MAX_GET_BYTES + 1)
            stream.close()
            if len(data) > MAX_GET_BYTES:
                raise errors.InvalidRequest(f"the object is larger than {MAX_GET_BYTES // 1024 ** 2} MB")
            meta["body_b64"] = base64.b64encode(data).decode()
            meta["body_name"] = str(p.get("Key", "object")).rsplit("/", 1)[-1] or "object"
            return _finish(meta, out, reveal)
        if service == "lambda" and operation == "invoke":
            out = client.invoke(**p)
            stream = out.pop("Payload", None)
            data = stream.read(MAX_INVOKE_RESULT + 1) if stream is not None else b""
            if len(data) > MAX_INVOKE_RESULT:
                meta["truncated"] = True
                data = data[:MAX_INVOKE_RESULT]
            out["Payload"] = data
            return _finish(meta, out, reveal)
        if client.can_paginate(py):
            pager = client.get_paginator(py)
            out = pager.paginate(**p, PaginationConfig={"MaxItems": max_items}).build_full_result()
            if out.get("NextToken"):
                meta["truncated"] = True
                out.pop("NextToken", None)
        else:
            out = getattr(client, py)(**p)
        if scope is not None:
            out = confine.filter_output(service, operation, out, scope)
        return _finish(meta, out, reveal)
    except ParamValidationError as exc:
        raise errors.InvalidRequest(str(exc).replace("\n", " ")[:500]) from None
    except ClientError as exc:
        code, msg = _client_error(exc)
        status = int(getattr(exc, "response", {}).get("ResponseMetadata", {}).get("HTTPStatusCode") or 400)
        cls = errors.Forbidden if status == 403 or "AccessDenied" in code or code == "UnauthorizedOperation" \
            else errors.NotFound if status == 404 else errors.InvalidRequest
        raise cls(f"AWS answered {code}" + (f": {msg}" if msg else ""), aws_error=code) from None
    except BotoCoreError as exc:
        raise errors.Unavailable(f"AWS couldn't be reached ({type(exc).__name__})", retry_after=5) from None


def _finish(meta: dict, out, reveal: bool) -> dict:
    result = _jsonable(out)
    found: set = set()
    if not reveal:
        result = mask(result, found)
    result, cut = _bounded(result)
    return {**meta, "result": result, "truncated": bool(meta.get("truncated") or cut), "masked": sorted(found)}


# ---- linked resources --------------------------------------------------------------------------------

ARNS = {
    "s3": re.compile(r"^arn:(aws|aws-us-gov|aws-cn):s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])$"),
    "secret": re.compile(r"^arn:(aws|aws-us-gov|aws-cn):secretsmanager:([a-z0-9-]+):(\d{12}):secret:([A-Za-z0-9/_+=.@-]{1,512})$"),
    "lambda": re.compile(r"^arn:(aws|aws-us-gov|aws-cn):lambda:([a-z0-9-]+):(\d{12}):function:([A-Za-z0-9_-]{1,64})(?::[A-Za-z0-9$_-]{1,128})?$"),
    "rds": re.compile(r"^arn:(aws|aws-us-gov|aws-cn):rds:([a-z0-9-]+):(\d{12}):db:([a-z][a-z0-9-]{0,62})$"),
}


def parse_resource_arn(arn: str) -> dict:
    arn = (arn or "").strip()
    for kind, rx in ARNS.items():
        m = rx.match(arn)
        if m:
            if kind == "s3":
                return {"kind": kind, "partition": m.group(1), "region": None, "account": None, "name": m.group(2), "arn": arn}
            return {"kind": kind, "partition": m.group(1), "region": m.group(2), "account": m.group(3),
                    "name": m.group(4), "arn": arn}
    raise errors.InvalidRequest("not an ARN Strata can link", next_step="Link an S3 bucket (arn:aws:s3:::name), a "
                                "Secrets Manager secret, a Lambda function or an RDS instance by its ARN.")


def describe_resource(settings, conn, creds: dict, res: dict) -> dict:
    """Check, through the role, that the resource exists in the connected account."""
    from botocore.exceptions import BotoCoreError, ClientError

    if res["partition"] != conn.partition:
        raise errors.InvalidRequest("the ARN is in another partition than the connected role")
    if res["account"] and res["account"] != conn.account_id:
        raise errors.Forbidden("the resource belongs to another AWS account than the connected role's",
                               next_step="Link resources of the connected account only.")
    try:
        if res["kind"] == "s3":
            c = tenant_client(creds, "s3", conn.default_region)
            # ExpectedBucketOwner: a bucket of another account is refused by S3 itself (TM-AWS-5).
            c.head_bucket(Bucket=res["name"], ExpectedBucketOwner=conn.account_id)
            loc = c.get_bucket_location(Bucket=res["name"], ExpectedBucketOwner=conn.account_id).get("LocationConstraint")
            return {"region": loc or "us-east-1"}
        region = check_region(res["region"], conn.partition, conn.regions or None)
        if res["kind"] == "secret":
            d = tenant_client(creds, "secretsmanager", region).describe_secret(SecretId=res["arn"])
            return {"region": region, "label": d.get("Name")}
        if res["kind"] == "lambda":
            d = tenant_client(creds, "lambda", region).get_function_configuration(FunctionName=res["arn"])
            return {"region": region, "label": d.get("FunctionName")}
        d = tenant_client(creds, "rds", region).describe_db_instances(DBInstanceIdentifier=res["arn"])
        return {"region": region, "label": (d.get("DBInstances") or [{}])[0].get("DBInstanceIdentifier")}
    except ClientError as exc:
        code, _ = _client_error(exc)
        raise errors.InvalidRequest(f"the role can't see this resource ({code})", aws_error=code) from None
    except BotoCoreError:
        raise errors.Unavailable("AWS couldn't be reached", retry_after=5) from None


def read_object(conn, creds: dict, bucket: str, key: str, limit: int) -> tuple[bytes, str | None]:
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        c = tenant_client(creds, "s3", conn.default_region)
        out = c.get_object(Bucket=bucket, Key=key, ExpectedBucketOwner=conn.account_id)
        size = int(out.get("ContentLength") or 0)
        stream = out["Body"]
        if size > limit:
            stream.close()
            raise errors.InvalidRequest(f"the object is {size} bytes; at most {limit // 1024 ** 2} MB here")
        data = stream.read(limit + 1)
        stream.close()
    except ClientError as exc:
        code, msg = _client_error(exc)
        raise errors.InvalidRequest(f"AWS answered {code}" + (f": {msg}" if msg else ""), aws_error=code) from None
    except BotoCoreError:
        raise errors.Unavailable("AWS couldn't be reached", retry_after=5) from None
    if len(data) > limit:
        raise errors.InvalidRequest(f"the object is larger than {limit // 1024 ** 2} MB")
    return data, out.get("ContentType")


# ---- console sign-in (federation) ------------------------------------------------------------------------

def console_url(conn, creds: dict, page: str, region: str, issuer: str) -> str:
    """A sign-in URL for the AWS console as the assumed role (the documented federation flow:
    getSigninToken with the role session, then a login URL). The session lasts as long as the
    credentials, 15 minutes; the destination is built from CONSOLE_PAGES, never taken from a
    tenant. The URL is a credential: it's returned once, never logged."""
    from urllib.parse import urlencode

    from ... import outbound

    signin, console = catalog.SIGNIN[conn.partition]
    if page not in catalog.CONSOLE_PAGES:
        raise errors.InvalidRequest(f"unknown console page {page[:40]!r}",
                                    next_step="One of: " + ", ".join(catalog.CONSOLE_PAGES) + ".")
    session = json.dumps({"sessionId": creds["AccessKeyId"], "sessionKey": creds["SecretAccessKey"],
                          "sessionToken": creds["SessionToken"]})
    try:
        r = outbound.request("GET", signin + "?" + urlencode({"Action": "getSigninToken", "Session": session}),
                             timeout=10, max_bytes=64_000)
    except (outbound.OutboundRefused, outbound.OutboundFailed):
        raise errors.Unavailable("the AWS sign-in service couldn't be reached", retry_after=10) from None
    try:
        token = r.json()["SigninToken"] if r.status_code == 200 else None
    except (ValueError, KeyError, TypeError):
        token = None
    if not token:
        raise errors.Unavailable(f"the AWS sign-in service answered {r.status_code}", retry_after=10)
    dest = console + catalog.CONSOLE_PAGES[page] + "?region=" + region
    return signin + "?" + urlencode({"Action": "login", "Issuer": issuer, "Destination": dest, "SigninToken": token})
