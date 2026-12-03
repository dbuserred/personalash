"""Functions: names, checks, the zip, the IAM additions to the CloudFormation template, and the AWS
calls (Lambda, CloudWatch Logs, EventBridge, Secrets Manager) made with the project's assumed role.

Names. A function `hello` of project prj_0a1b2c3d4e... is the Lambda function
`strata-0a1b2c3d4e-hello`: the project's 10-character short ID is in every name, the Functions
permissions in the template allow lambda:* on `strata-<that short id>-*` only, and Strata refuses a
function (or log group, rule, secret) of any other name. A function Strata finds already existing
under the name must carry the tag strata-project=<this project> and live in the connected account,
or it's left alone (TM-FN-1).

The zip. Strata builds it (one file, the person's source, capped at MAX_SOURCE_BYTES) in memory
with fixed timestamps, so the same source always gives the same bytes and the same SHA-256: a
deploy whose code AWS already has skips UpdateFunctionCode, and nothing the tenant uploads is ever
unpacked by Strata (TM-FN-3).
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import zipfile

from ... import errors
from .templates import RUNTIMES, TEMPLATES

NAME = re.compile(r"^[a-z][a-z0-9-]{0,38}[a-z0-9]$|^[a-z]$")
MAX_SOURCE_BYTES = 256 * 1024
MAX_ZIP_BYTES = 1024 ** 2
MAX_ENV_VARS = 40
MAX_ENV_BYTES = 3500           # Lambda's limit for all variables is 4 KB; Strata's own take the rest
ENV_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,99}$")
RESERVED_ENV = ("STRATA_", "AWS_", "LAMBDA_", "_HANDLER", "_X_AMZN")
MEMORY = (128, 10240)
TIMEOUT = (1, 900)
MAX_PAYLOAD = 256 * 1024       # an invocation's payload (Lambda's own limit for async is 256 KB)
MAX_RESULT = 1024 ** 2         # an invocation's result, as shown
MAX_LOG_MINUTES = 24 * 60
MAX_LOG_EVENTS = 500
MAX_LOG_MESSAGE = 4096
EXECUTION_ROLE_PREFIX = "StrataFunctionsExecution-"   # every function: its own logs, nothing else
KEY_ROLE_PREFIX = "StrataFunctionsWithKey-"           # functions an owner gave the service_role key
UPDATE_STACK = ("Update your stack: an owner opens Settings, Integrations, AWS, ticks Functions (or picks the "
                "Functions preset), downloads the template again and updates the CloudFormation stack with it.")


# ---- names ----------------------------------------------------------------------------------------

def short(project_id: str) -> str:
    """The project's short ID in AWS names: 10 hex characters of its ID."""
    tail = project_id.split("_", 1)[-1].lower()
    return re.sub(r"[^a-z0-9]", "", tail)[:10] or "x"


def prefix(project_id: str) -> str:
    return f"strata-{short(project_id)}-"


def aws_name(project_id: str, name: str) -> str:
    return prefix(project_id) + name


def check_name(name: str) -> str:
    name = (name or "").strip()
    if not NAME.match(name):
        raise errors.InvalidRequest(f"{name[:60]!r} isn't a function name Strata can use",
                                    next_step="Lowercase letters, digits and hyphens, up to 40 characters, "
                                              "starting with a letter (e.g. hello, send-email).")
    return name


def execution_role(project_id: str, service_role: bool = False) -> str:
    """The role a function runs as: StrataFunctionsExecution-<short> (its logs only), or, for a
    function an owner gave the service_role key, StrataFunctionsWithKey-<short>, the only role that
    may read the project's service_role secret (TM-FN-9)."""
    return (KEY_ROLE_PREFIX if service_role else EXECUTION_ROLE_PREFIX) + short(project_id)


def execution_role_arn(partition: str, account: str, project_id: str, service_role: bool = False) -> str:
    return f"arn:{partition}:iam::{account}:role/{execution_role(project_id, service_role)}"


def secret_name(project_id: str) -> str:
    return f"strata/{project_id}/service_role"


def log_group(fn_aws_name: str) -> str:
    return "/aws/lambda/" + fn_aws_name


FN_ARN = re.compile(r"^arn:(aws|aws-us-gov|aws-cn):lambda:([a-z0-9-]+):(\d{12}):function:([A-Za-z0-9_-]{1,64})$")


def check_arn(arn: str | None, conn, project_id: str) -> str:
    """A function ARN Strata will act on: in the connected account, named for this project (TM-FN-1)."""
    m = FN_ARN.match(arn or "")
    if not m or m.group(3) != conn.account_id or not m.group(4).startswith(prefix(project_id)) \
            or m.group(1) != conn.partition:
        raise errors.Forbidden("that function isn't this project's, in the connected AWS account",
                               next_step="Deploy it again from the Functions page.")
    return arn


# ---- inputs -----------------------------------------------------------------------------------------

def check_runtime(runtime: str) -> str:
    if runtime not in RUNTIMES:
        raise errors.InvalidRequest(f"unknown runtime {str(runtime)[:30]!r}", next_step="nodejs22.x or python3.13.")
    return runtime


def check_template(template: str) -> str:
    if template not in TEMPLATES:
        raise errors.InvalidRequest(f"unknown template {str(template)[:30]!r}",
                                    next_step="One of: " + ", ".join(TEMPLATES) + ".")
    return template


def check_source(source: str) -> str:
    if not isinstance(source, str) or not source.strip():
        raise errors.InvalidRequest("the function's code is empty")
    if len(source.encode()) > MAX_SOURCE_BYTES:
        raise errors.PayloadTooLarge(f"the code is {len(source.encode())} bytes; at most {MAX_SOURCE_BYTES // 1024} KB",
                                     next_step="Keep functions small; put large libraries in a Lambda layer.")
    if "\x00" in source:
        raise errors.InvalidRequest("the code contains a NUL character")
    return source


def check_env(env: dict | None) -> dict:
    env = dict(env or {})
    if len(env) > MAX_ENV_VARS:
        raise errors.InvalidRequest(f"at most {MAX_ENV_VARS} environment variables")
    out = {}
    for k, v in env.items():
        if not ENV_NAME.match(str(k)) or str(k).upper().startswith(RESERVED_ENV):
            raise errors.InvalidRequest(f"{str(k)[:60]!r} isn't a name you can set",
                                        next_step="Letters, digits and _; not starting STRATA_, AWS_ or LAMBDA_ "
                                                  "(Strata and AWS set those).")
        if not isinstance(v, str):
            raise errors.InvalidRequest(f"{k}: values are strings")
        out[str(k)] = v
    if len(json.dumps(out)) > MAX_ENV_BYTES:
        raise errors.InvalidRequest(f"the environment variables are too long (at most {MAX_ENV_BYTES} bytes in all)")
    return out


def check_memory(mb: int) -> int:
    if not isinstance(mb, int) or not MEMORY[0] <= mb <= MEMORY[1]:
        raise errors.InvalidRequest(f"memory is {MEMORY[0]} to {MEMORY[1]} MB")
    return mb


def check_timeout(s: int) -> int:
    if not isinstance(s, int) or not TIMEOUT[0] <= s <= TIMEOUT[1]:
        raise errors.InvalidRequest(f"the timeout is {TIMEOUT[0]} to {TIMEOUT[1]} seconds")
    return s


_RATE = re.compile(r"^rate\((\d{1,4}) (minute|minutes|hour|hours|day|days)\)$")
_CRON_FIELD = re.compile(r"^[0-9A-Za-z*?/,#L-]{1,40}$")


def check_schedule(expr: str | None) -> str | None:
    """An EventBridge schedule expression: rate(N unit) or cron(6 fields). None or '' is no schedule."""
    if expr is None or not str(expr).strip():
        return None
    expr = str(expr).strip()
    m = _RATE.match(expr)
    if m:
        n, unit = int(m.group(1)), m.group(2)
        if n < 1 or (n == 1) != (not unit.endswith("s")):
            raise errors.InvalidRequest(f"{expr!r}: say rate(1 hour) or rate(5 hours) (singular only for 1)")
        return expr
    if expr.startswith("cron(") and expr.endswith(")"):
        fields = expr[5:-1].split()
        if len(fields) == 6 and all(_CRON_FIELD.match(f) for f in fields) and "?" in (fields[2], fields[4]):
            return expr
        raise errors.InvalidRequest(f"{expr[:80]!r} isn't an EventBridge cron expression",
                                    next_step="Six fields: minutes hours day-of-month month day-of-week year, with ? "
                                              "in day-of-month or day-of-week, e.g. cron(0 9 * * ? *) for 09:00 UTC.")
    raise errors.InvalidRequest(f"{expr[:80]!r} isn't a schedule",
                                next_step="rate(15 minutes), rate(1 hour), rate(1 day), or cron(0 9 * * ? *).")


# ---- the zip ----------------------------------------------------------------------------------------

def build_zip(runtime: str, source: str) -> bytes:
    """One file, fixed timestamp and permissions: the same source gives the same bytes."""
    fname = RUNTIMES[runtime][0]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo(fname, date_time=(2020, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, source.encode())
    data = buf.getvalue()
    if len(data) > MAX_ZIP_BYTES:
        raise errors.PayloadTooLarge("the zipped code is too large")
    return data


def code_sha256(zip_bytes: bytes) -> str:
    """Hex, for Strata's records; Lambda reports base64 (aws_sha)."""
    return hashlib.sha256(zip_bytes).hexdigest()


def aws_sha(hex_sha: str) -> str:
    return base64.b64encode(bytes.fromhex(hex_sha)).decode()


# ---- output that reaches the console -------------------------------------------------------------------

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f‪-‮⁦-⁩]")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def clean(text: str, limit: int) -> str:
    """Log text as plain text: ANSI escapes, control and bidi characters removed, length capped
    (TM-FN-6). The dashboard and terminal show it with textContent, never as markup."""
    text = _ANSI.sub("", str(text or ""))
    text = _CONTROL.sub("", text)
    return text if len(text) <= limit else text[:limit] + "…"


_REPORT = re.compile(r"Duration: ([\d.]+) ms\s+Billed Duration: (\d+) ms\s+Memory Size: (\d+) MB\s+"
                     r"Max Memory Used: (\d+) MB")


def report(log_tail: str) -> dict:
    m = _REPORT.search(log_tail or "")
    if not m:
        return {}
    return {"duration_ms": float(m.group(1)), "billed_ms": int(m.group(2)), "memory_mb": int(m.group(3)),
            "max_memory_used_mb": int(m.group(4))}


# ---- the CloudFormation template's Functions resources ------------------------------------------------------

def template_additions(project_id: str) -> tuple[dict, dict, list]:
    """(resources, outputs, StrataAccess policy statements) that give the template Functions:

      * StrataFunctionsExecution-<short>: the role functions run as. Lambda may assume it; it has
        AWSLambdaBasicExecutionRole (its own logs), nothing else;
      * StrataFunctionsWithKey-<short>: the role of the functions an owner gave the service_role
        key: the same, and it may read one secret, this project's strata/<project>/service_role.
        Strata alone picks a function's role (by that owner-only setting); no request names one;
      * on the StrataAccess role, an inline policy: lambda:* on strata-<short>-* functions only,
        iam:PassRole on those two execution roles only (and only to Lambda), CloudWatch Logs reads
        on /aws/lambda/strata-<short>-*, EventBridge rules strata-<short>-*, and the one secret."""
    s = short(project_id)
    fn = {"Fn::Sub": "arn:${AWS::Partition}:lambda:*:${AWS::AccountId}:function:strata-" + s + "-*"}
    logs = {"Fn::Sub": "arn:${AWS::Partition}:logs:*:${AWS::AccountId}:log-group:/aws/lambda/strata-" + s + "-*"}
    rule = {"Fn::Sub": "arn:${AWS::Partition}:events:*:${AWS::AccountId}:rule/strata-" + s + "-*"}
    secret = {"Fn::Sub": "arn:${AWS::Partition}:secretsmanager:*:${AWS::AccountId}:secret:strata/" + project_id
                         + "/service_role-*"}

    def exec_role(service_role: bool) -> dict:
        props = {
            "RoleName": execution_role(project_id, service_role),
            "Description": (f"Strata functions of project {project_id} that an owner gave the service_role key run "
                            "as this role (their own logs, and that one secret)") if service_role else
                           f"Strata functions of project {project_id} run as this role (their own logs only)",
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
            "ManagedPolicyArns": [{"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/service-role/"
                                              "AWSLambdaBasicExecutionRole"}],
            "Tags": [{"Key": "strata-project", "Value": project_id}],
        }
        if service_role:
            props["Policies"] = [{"PolicyName": "StrataServiceRoleSecret", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret}]}}]
        return {"Type": "AWS::IAM::Role", "Properties": props}

    statements = [
        {"Sid": "StrataFunctionsList", "Effect": "Allow", "Action": ["lambda:ListFunctions", "lambda:GetAccountSettings"],
         "Resource": "*"},
        {"Sid": "StrataFunctionsManage", "Effect": "Allow", "Action": "lambda:*",
         "Resource": [fn, {"Fn::Sub": "arn:${AWS::Partition}:lambda:*:${AWS::AccountId}:function:strata-" + s + "-*:*"}]},
        {"Sid": "StrataFunctionsPassRole", "Effect": "Allow", "Action": "iam:PassRole",
         "Resource": [{"Fn::GetAtt": ["StrataFunctionsExecutionRole", "Arn"]},
                      {"Fn::GetAtt": ["StrataFunctionsWithKeyRole", "Arn"]}],
         "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}},
        {"Sid": "StrataFunctionsLogs", "Effect": "Allow",
         "Action": ["logs:FilterLogEvents", "logs:GetLogEvents", "logs:DescribeLogStreams"],
         "Resource": [logs, {"Fn::Sub": "arn:${AWS::Partition}:logs:*:${AWS::AccountId}:log-group:/aws/lambda/strata-"
                                        + s + "-*:*"}]},
        {"Sid": "StrataFunctionsSchedules", "Effect": "Allow",
         "Action": ["events:PutRule", "events:DescribeRule", "events:DeleteRule", "events:PutTargets",
                    "events:RemoveTargets", "events:TagResource"], "Resource": rule},
        {"Sid": "StrataFunctionsSecret", "Effect": "Allow",
         "Action": ["secretsmanager:CreateSecret", "secretsmanager:PutSecretValue", "secretsmanager:DescribeSecret",
                    "secretsmanager:DeleteSecret", "secretsmanager:TagResource"], "Resource": secret},
    ]
    outputs = {"FunctionsExecutionRoleArn": {"Description": "The role Strata's functions run as.",
                                             "Value": {"Fn::GetAtt": ["StrataFunctionsExecutionRole", "Arn"]}},
               "FunctionsWithKeyRoleArn": {"Description": "The role of functions an owner gave the service_role key.",
                                           "Value": {"Fn::GetAtt": ["StrataFunctionsWithKeyRole", "Arn"]}}}
    return {"StrataFunctionsExecutionRole": exec_role(False), "StrataFunctionsWithKeyRole": exec_role(True)}, \
        outputs, statements


def add_to_template(doc: dict, project_id: str) -> dict:
    resources, outputs, statements = template_additions(project_id)
    doc["Resources"].update(resources)
    doc["Outputs"].update(outputs)
    role = doc["Resources"]["StrataAccessRole"]["Properties"]
    role.setdefault("Policies", []).append(
        {"PolicyName": "StrataFunctions", "PolicyDocument": {"Version": "2012-10-17", "Statement": statements}})
    return doc
