"""Deploying and deleting a function, as durable Strata operations.

  strata.function.deploy   secret -> code -> url -> schedule -> finish
  strata.function.delete   schedule -> url -> function -> secret -> forget

Each step reconciles AWS with the function's row and is safe to run again: the code step compares
Lambda's CodeSha256 with the zip's (Strata builds the zip deterministically), creating, updating or
leaving the function; the URL, schedule and secret steps create what's missing, change what
differs and treat "already exists" / "not found" as done. So a failed operation is retried from its
failed step (Operations page, Retry) once the cause is fixed, e.g. after the customer updated their
CloudFormation stack.

Where they run. The steps need Strata's AWS identity, which only the API pods have (TM-AWS-2: the
controller has none), so these types are in operations.API_RUN: the controller skips them, and the
API runs each right after accepting it, when it's retried, and, when a step waited or will retry
(AWS throttled, IAM still propagating), on the next request to the project's Functions API.

Credentials: the role is assumed as the person who asked (their ID is in the operation's params,
not in its hashed request), with the usual session tags, so the customer's CloudTrail shows who.
"""
from __future__ import annotations

import json
import logging
import time

from sqlalchemy import select

from ... import errors
from ...models import Operation, Project, StrataFunction
from ...operations import API_RUN, TERMINAL_OPS, Engine, Step, W, workflow
from . import core as F
from .templates import RUNTIMES

log = logging.getLogger("control_plane.strata.functions")

DEPLOY = "strata.function.deploy"
DELETE = "strata.function.delete"
WAIT_TRIES = 20      # polls of a function still being created or updated, within one step
SLEEP = time.sleep   # tests replace it
CORS = {"AllowOrigins": ["*"], "AllowMethods": ["*"], "MaxAge": 300,
        "AllowHeaders": ["authorization", "content-type", "apikey", "x-signature-256"]}
PUBLIC_PERMISSIONS = ("strata-url-public", "strata-url-public-invoke")
SCHEDULE_PERMISSION = "strata-schedule"


# ---- helpers ---------------------------------------------------------------------------------------------

def _fn(w: W) -> StrataFunction:
    fn = w.db.get(StrataFunction, w.op.request.get("function_id"))
    if fn is None or fn.project_id != w.op.project_id:
        raise errors.PermanentStepError("the function no longer exists", "not_found")
    return fn


def _aws(w: W, fn: StrataFunction):
    """(connection, credentials) for the person who asked, through the project's verified role."""
    from ..aws import core as aws_core

    conn = aws_core.owned(w.db, w.op.project_id)
    if conn is None or conn.status != "verified" or not conn.role_arn or conn.verified_role_arn != conn.role_arn:
        raise errors.PermanentStepError("the project's AWS role isn't connected and verified", "aws_connection",
                                        next_step="An owner connects AWS in Settings, Integrations, AWS, then retry.")
    req = w.op.request
    w.db.commit()  # no transaction held open across AWS calls
    creds = aws_core.assume(w.p.settings, conn, account_id=req.get("_account") or "unknown",
                            principal_id=req.get("_principal") or w.op.requester_id or "unknown")
    return conn, creds


def client(creds: dict, service: str, region: str):
    from ..aws import core as aws_core

    return aws_core.tenant_client(creds, service, region)


def code_of(exc) -> tuple[str, str, int]:
    r = getattr(exc, "response", {}) or {}
    e = r.get("Error", {}) or {}
    return (str(e.get("Code") or "Error")[:80], str(e.get("Message") or "")[:300],
            int((r.get("ResponseMetadata") or {}).get("HTTPStatusCode") or 400))


def denied(code: str, status: int) -> bool:
    return status == 403 or "AccessDenied" in code or code in ("UnauthorizedOperation", "AuthorizationError",
                                                               "UnrecognizedClientException")


def step_error(exc, what: str) -> Exception:
    """A botocore error as a step error: missing permissions name the fix (update the stack)."""
    from botocore.exceptions import ClientError

    if not isinstance(exc, ClientError):
        return errors.Unavailable(f"AWS couldn't be reached ({type(exc).__name__})", retry_after=5)
    code, msg, status = code_of(exc)
    if denied(code, status):
        return errors.PermanentStepError(f"the project's AWS role may not {what} ({code})", "permission",
                                         next_step=F.UPDATE_STACK)
    if code in ("ThrottlingException", "TooManyRequestsException", "ServiceException", "ResourceConflictException",
                "ConcurrentModificationException", "InternalFailure", "ServiceUnavailable"):
        return errors.StepError(f"AWS is busy ({code}); retrying", "aws_throttled")
    if code == "InvalidParameterValueException" and "role" in msg.lower():
        # A new execution role takes a few seconds to propagate in IAM; a missing one never does.
        return errors.StepError(f"Lambda can't use the execution role yet ({msg[:200]})", "permission",
                                next_step=F.UPDATE_STACK)
    return errors.PermanentStepError(f"AWS answered {code}" + (f": {msg}" if msg else ""), "aws")


def _calls(what: str):
    """Run fn(), mapping AWS errors to step errors."""
    from botocore.exceptions import BotoCoreError, ClientError

    def wrap(fn):
        try:
            return fn()
        except (ClientError, BotoCoreError) as exc:
            raise step_error(exc, what) from None
    return wrap


def missing(exc) -> bool:
    from botocore.exceptions import ClientError

    return isinstance(exc, ClientError) and code_of(exc)[0] in ("ResourceNotFoundException", "NotFoundException")


def _ignore_missing(fn) -> bool:
    """fn(); True if it ran, False if AWS said the thing isn't there."""
    from botocore.exceptions import ClientError

    try:
        fn()
        return True
    except ClientError as exc:
        if missing(exc):
            return False
        raise


def _ignore_conflict(fn) -> None:
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if code_of(exc)[0] not in ("ResourceConflictException", "ResourceExistsException"):
            raise


def _wait_ready(lam, fn: StrataFunction, cfg: dict) -> dict:
    """Until the function is Active and not being updated (bounded; then the step retries)."""
    for _ in range(WAIT_TRIES):
        state, upd = cfg.get("State"), cfg.get("LastUpdateStatus")
        if state == "Failed" or upd == "Failed":
            raise errors.PermanentStepError("Lambda couldn't set the function up: " +
                                            str(cfg.get("StateReason") or cfg.get("LastUpdateStatusReason") or "")[:300],
                                            "aws")
        if state in (None, "Active", "Inactive") and upd in (None, "Successful"):
            return cfg
        SLEEP(1)
        cfg = lam.get_function_configuration(FunctionName=fn.aws_name)
    raise errors.StepError("the function is still being updated in AWS; retrying", "aws_busy")


def _anon_key(w: W, proj: Project, current: str | None) -> str:
    """The project's anon key; the one the function already has, while it's still this key
    generation's (a fresh one each deploy would make every deploy change the configuration)."""
    from .. import tokens
    from ..dataplane import api_keys, project_secret

    row, secret = project_secret(w.db, w.p, proj)
    if current:
        try:
            claims = tokens.verify(current, secret)
        except Exception:  # noqa: BLE001 - not ours, or not current: issue a new one
            claims = None
        if claims and claims.get("ref") == proj.id and claims.get("role") == "anon" \
                and claims.get("gen") == row.generation:
            return current
    return api_keys(proj, secret, row.generation)["anon"]


def custom_env(w_db, vault, fn: StrataFunction) -> dict:
    if not fn.env_secret_ref:
        return {}
    from ...crypto import read_secret

    try:
        return json.loads(read_secret(w_db, vault, fn.env_secret_ref, tenant_id=fn.tenant_id))
    except errors.NotFound:
        return {}


def _environment(w: W, fn: StrataFunction, proj: Project, current: dict) -> dict:
    env = custom_env(w.db, w.p.vault, fn)
    env.update({"STRATA_URL": w.op.request.get("strata_url") or "",
                "STRATA_ANON_KEY": _anon_key(w, proj, current.get("STRATA_ANON_KEY"))})
    if fn.service_role:
        # The secret's name, never the key (TM-FN-4): the code reads the value at run time.
        env["STRATA_SERVICE_ROLE_SECRET"] = F.secret_name(fn.project_id)
    return env


def _tags(fn: StrataFunction) -> dict:
    return {"strata-project": fn.project_id, "strata-function": fn.name, "managed-by": "strata"}


# ---- deploy ---------------------------------------------------------------------------------------------

def _secret(w: W):
    fn = _fn(w)
    if not fn.service_role:
        return {"secret": "not used"}
    from ..dataplane import api_keys, project_secret

    proj = w.project()
    conn, creds = _aws(w, fn)
    fn = _fn(w)
    row, secret = project_secret(w.db, w.p, proj)
    value = api_keys(proj, secret, row.generation)["service_role"]
    name = F.secret_name(fn.project_id)
    sm = client(creds, "secretsmanager", fn.region)
    from botocore.exceptions import ClientError

    def put():
        try:
            out = sm.create_secret(Name=name, SecretString=value, Description=f"Strata project {fn.project_id}: the "
                                   "service_role key, for its functions (strata/functions)",
                                   Tags=[{"Key": "strata-project", "Value": fn.project_id}])
        except ClientError as exc:
            if code_of(exc)[0] != "ResourceExistsException":
                raise
            out = sm.put_secret_value(SecretId=name, SecretString=value)
        return out

    out = _calls("store the service_role key in Secrets Manager (secretsmanager:CreateSecret)")(put)
    arn = str(out.get("ARN") or "")
    if conn.account_id and f":{conn.account_id}:" not in arn:
        raise errors.PermanentStepError("Secrets Manager answered for another account", "aws")
    return {"secret": name}


def _code(w: W):
    from botocore.exceptions import ClientError

    fn = _fn(w)
    proj = w.project()
    conn, creds = _aws(w, fn)
    fn = _fn(w)
    zipb = F.build_zip(fn.runtime, fn.source)
    sha = F.code_sha256(zipb)
    lam = client(creds, "lambda", fn.region)
    # The role is Strata's choice, by the owner-only service_role setting: only those functions run
    # as the role that may read the key. A function deployed before there were two roles moves to
    # its role here, on its next deploy (TM-FN-9).
    role = F.execution_role_arn(conn.partition, conn.account_id, fn.project_id, fn.service_role)
    handler = RUNTIMES[fn.runtime][1]
    run = _calls("manage Lambda functions named " + F.prefix(fn.project_id) + "* (or pass "
                 + F.execution_role(fn.project_id, fn.service_role) + ")")

    def get():
        try:
            return lam.get_function(FunctionName=fn.aws_name)
        except ClientError as exc:
            if missing(exc):
                return None
            raise

    cur = run(get)
    if cur is None:
        env = _environment(w, fn, proj, {})
        out = run(lambda: lam.create_function(
            FunctionName=fn.aws_name, Runtime=fn.runtime, Role=role, Handler=handler, Code={"ZipFile": zipb},
            Description=f"Strata function {fn.name} of project {fn.project_id}", Timeout=fn.timeout_s,
            MemorySize=fn.memory_mb, Environment={"Variables": env}, Tags=_tags(fn), Architectures=["arm64"]))
        F.check_arn(out.get("FunctionArn"), conn, fn.project_id)
        run(lambda: _wait_ready(lam, fn, out))
        arn, changed = out["FunctionArn"], "created"
    else:
        cfg, tags = cur.get("Configuration") or {}, cur.get("Tags") or {}
        if tags.get("strata-project") != fn.project_id:
            # A function of this name that another project (or someone else) made: left alone (TM-FN-1).
            raise errors.PermanentStepError(f"a Lambda function named {fn.aws_name} already exists in the account "
                                            "and isn't this project's", "conflict",
                                            next_step="Rename the function in Strata, or delete that Lambda function.")
        F.check_arn(cfg.get("FunctionArn"), conn, fn.project_id)
        cfg = run(lambda: _wait_ready(lam, fn, cfg))
        changed = "unchanged"
        if cfg.get("CodeSha256") != F.aws_sha(sha):
            cfg = run(lambda: lam.update_function_code(FunctionName=fn.aws_name, ZipFile=zipb))
            cfg = run(lambda: _wait_ready(lam, fn, cfg))
            changed = "code"
        current_env = ((cfg.get("Environment") or {}).get("Variables") or {})
        env = _environment(w, fn, proj, current_env)
        want = {"Runtime": fn.runtime, "Role": role, "Handler": handler, "Timeout": fn.timeout_s,
                "MemorySize": fn.memory_mb}
        if any(cfg.get(k) != v for k, v in want.items()) or current_env != env:
            cfg = run(lambda: lam.update_function_configuration(FunctionName=fn.aws_name, Environment={"Variables": env},
                                                                **want))
            run(lambda: _wait_ready(lam, fn, cfg))
            changed = "configuration" if changed == "unchanged" else changed + "+configuration"
        arn = cfg.get("FunctionArn") or (cur.get("Configuration") or {}).get("FunctionArn")
    fn = _fn(w)
    fn.arn, fn.deployed_sha256 = arn, sha
    w.db.commit()
    return {"arn": arn, "code_sha256": sha, "change": changed}


def _remove_permission(lam, fn: StrataFunction, sid: str) -> None:
    _ignore_missing(lambda: lam.remove_permission(FunctionName=fn.aws_name, StatementId=sid))


def _url(w: W):
    from botocore.exceptions import ClientError

    fn = _fn(w)
    want = fn.url_auth
    if want is None and fn.url is None and fn.url_auth_live is None:
        return {"url": None}
    conn, creds = _aws(w, fn)
    fn = _fn(w)
    lam = client(creds, "lambda", fn.region)
    run = _calls("manage the function's URL (lambda:CreateFunctionUrlConfig)")
    if want is None:
        run(lambda: _ignore_missing(lambda: lam.delete_function_url_config(FunctionName=fn.aws_name)))
        for sid in PUBLIC_PERMISSIONS:
            run(lambda sid=sid: _remove_permission(lam, fn, sid))
        fn.url = fn.url_auth_live = None
        w.db.commit()
        return {"url": None}

    def get():
        try:
            return lam.get_function_url_config(FunctionName=fn.aws_name)
        except ClientError as exc:
            if missing(exc):
                return None
            raise

    cfg = run(get)
    if cfg is None:
        cfg = run(lambda: lam.create_function_url_config(FunctionName=fn.aws_name, AuthType=want, Cors=CORS))
    elif cfg.get("AuthType") != want:
        cfg = run(lambda: lam.update_function_url_config(FunctionName=fn.aws_name, AuthType=want, Cors=CORS))
    if want == "NONE":
        # Public: anyone with the URL can call it (an owner chose this; the function checks the JWT).
        run(lambda: _ignore_conflict(lambda: lam.add_permission(
            FunctionName=fn.aws_name, StatementId=PUBLIC_PERMISSIONS[0], Action="lambda:InvokeFunctionUrl",
            Principal="*", FunctionUrlAuthType="NONE")))
        run(lambda: _ignore_conflict(lambda: lam.add_permission(
            FunctionName=fn.aws_name, StatementId=PUBLIC_PERMISSIONS[1], Action="lambda:InvokeFunction",
            Principal="*", InvokedViaFunctionUrl=True)))
    elif fn.url_auth_live == "NONE":
        for sid in PUBLIC_PERMISSIONS:
            run(lambda sid=sid: _remove_permission(lam, fn, sid))
    fn = _fn(w)
    fn.url, fn.url_auth_live = cfg.get("FunctionUrl"), want
    w.db.commit()
    return {"url": fn.url, "url_auth": want}


def _schedule(w: W):
    fn = _fn(w)
    if fn.schedule is None and fn.schedule_rule_arn is None:
        return {"schedule": None}
    conn, creds = _aws(w, fn)
    fn = _fn(w)
    ev = client(creds, "events", fn.region)
    lam = client(creds, "lambda", fn.region)
    run = _calls("manage EventBridge rules named " + F.prefix(fn.project_id) + "* (events:PutRule)")
    if fn.schedule is None:
        run(lambda: _ignore_missing(lambda: ev.remove_targets(Rule=fn.aws_name, Ids=["strata"])))
        run(lambda: _ignore_missing(lambda: ev.delete_rule(Name=fn.aws_name)))
        run(lambda: _remove_permission(lam, fn, SCHEDULE_PERMISSION))
        fn.schedule_rule_arn = None
        w.db.commit()
        return {"schedule": None}
    out = run(lambda: ev.put_rule(Name=fn.aws_name, ScheduleExpression=fn.schedule, State="ENABLED",
                                  Description=f"Strata function {fn.name} of project {fn.project_id}",
                                  Tags=[{"Key": "strata-project", "Value": fn.project_id}]))
    rule_arn = out["RuleArn"]
    if f":{conn.account_id}:rule/{fn.aws_name}" not in rule_arn:
        raise errors.PermanentStepError("EventBridge answered for another account or rule", "aws")
    t = run(lambda: ev.put_targets(Rule=fn.aws_name, Targets=[{"Id": "strata", "Arn": fn.arn}]))
    if t.get("FailedEntryCount"):
        raise errors.PermanentStepError("EventBridge refused the target: " +
                                        str((t.get("FailedEntries") or [{}])[0].get("ErrorMessage") or "")[:200], "aws")
    run(lambda: _ignore_conflict(lambda: lam.add_permission(
        FunctionName=fn.aws_name, StatementId=SCHEDULE_PERMISSION, Action="lambda:InvokeFunction",
        Principal="events.amazonaws.com", SourceArn=rule_arn)))
    fn = _fn(w)
    fn.schedule_rule_arn = rule_arn
    w.db.commit()
    return {"schedule": fn.schedule, "rule_arn": rule_arn}


def _finish(w: W):
    from ...authz import SYSTEM, audit

    fn = _fn(w)
    fn.status, fn.status_detail = "active", None
    audit(w.db, SYSTEM, "functions.deployed", tenant_id=fn.tenant_id, project_id=fn.project_id, resource_id=fn.id,
          operation_id=w.op.id, result="ok", function=fn.aws_name, code_sha256=fn.deployed_sha256,
          requested_by=w.op.requester_id)
    return {"status": "active"}


def _failed(w: W, exc: Exception) -> None:
    from ...observability import public_error

    fn = w.db.get(StrataFunction, w.op.request.get("function_id"))
    if fn is not None and fn.last_operation_id == w.op.id:
        fn.status = "failed"
        detail = public_error(exc)
        nxt = getattr(exc, "next_step", None)
        fn.status_detail = (detail + (" " + nxt if nxt else ""))[:500]


workflow(DEPLOY, Step("secret", _secret), Step("code", _code), Step("url", _url), Step("schedule", _schedule),
         Step("finish", _finish), on_fail=_failed)


# ---- delete ---------------------------------------------------------------------------------------------

def _del_schedule(w: W):
    fn = _fn(w)
    fn.schedule = None
    w.db.commit()
    return _schedule(w)


def _del_url(w: W):
    fn = _fn(w)
    fn.url_auth = None
    w.db.commit()
    return _url(w)


def _del_function(w: W):
    from botocore.exceptions import ClientError

    fn = _fn(w)
    conn, creds = _aws(w, fn)
    fn = _fn(w)
    lam = client(creds, "lambda", fn.region)
    run = _calls("delete Lambda functions named " + F.prefix(fn.project_id) + "*")

    def get():
        try:
            return lam.get_function(FunctionName=fn.aws_name)
        except ClientError as exc:
            if missing(exc):
                return None
            raise

    cur = run(get)
    if cur is None:
        return {"deleted": False}
    if (cur.get("Tags") or {}).get("strata-project") != fn.project_id:
        raise errors.PermanentStepError(f"the Lambda function {fn.aws_name} isn't this project's; it was left alone",
                                        "conflict")
    F.check_arn((cur.get("Configuration") or {}).get("FunctionArn"), conn, fn.project_id)
    run(lambda: _ignore_missing(lambda: lam.delete_function(FunctionName=fn.aws_name)))
    return {"deleted": True}


def _del_secret(w: W):
    fn = _fn(w)
    others = w.db.scalars(select(StrataFunction.id).where(StrataFunction.project_id == fn.project_id,
                                                          StrataFunction.id != fn.id,
                                                          StrataFunction.service_role.is_(True))).first()
    if not fn.service_role or others:
        return {"secret": "kept" if others else "not used"}
    conn, creds = _aws(w, fn)
    fn = _fn(w)
    sm = client(creds, "secretsmanager", fn.region)
    _calls("delete the service_role secret (secretsmanager:DeleteSecret)")(
        lambda: _ignore_missing(lambda: sm.delete_secret(SecretId=F.secret_name(fn.project_id), RecoveryWindowInDays=7)))
    return {"secret": "deleted (recoverable for 7 days)"}


def _forget(w: W):
    from ...authz import SYSTEM, audit

    fn = _fn(w)
    retire_env(w.db, fn)
    audit(w.db, SYSTEM, "functions.deleted", tenant_id=fn.tenant_id, project_id=fn.project_id, resource_id=fn.id,
          operation_id=w.op.id, result="ok", function=fn.aws_name, requested_by=w.op.requester_id)
    w.db.delete(fn)
    return {"deleted": fn.aws_name}


def retire_env(db, fn: StrataFunction) -> None:
    from ... import clock
    from ...models import Secret

    if fn.env_secret_ref:
        sec = db.get(Secret, fn.env_secret_ref.split("/")[-1].split("#")[0])
        if sec is not None and sec.deleted_at is None:
            sec.deleted_at = clock.now()


workflow(DELETE, Step("schedule", _del_schedule), Step("url", _del_url), Step("function", _del_function),
         Step("secret", _del_secret), Step("forget", _forget), on_fail=_failed)


# ---- running them in the API process ----------------------------------------------------------------------------

def run_now(platform, op_id: str) -> None:
    """Run one operation here (an API process, which has the AWS identity)."""
    eng = Engine(platform.sessions, platform, lease_s=180)
    eng.api_runner = True
    try:
        if eng.claim(op_id):
            eng.execute(op_id)
    except Exception:  # noqa: BLE001 - the operation records its own failures; this is the engine itself
        log.exception("running %s", op_id)


def resume(platform, project_id: str, limit: int = 3) -> int:
    """Run this project's function operations that are due again (a step waited or will retry, or
    the API process running them stopped)."""
    from sqlalchemy import or_

    from ... import clock

    now = clock.now()
    with platform.sessions() as db:
        ids = list(db.scalars(select(Operation.id).where(
            Operation.project_id == project_id, Operation.type.in_((DEPLOY, DELETE)),
            Operation.state.in_(("accepted", "running")),
            or_(Operation.next_attempt_at.is_(None), Operation.next_attempt_at <= now),
            or_(Operation.lease_until.is_(None), Operation.lease_until < now)).order_by(Operation.created_at).limit(limit)))
    for oid in ids:
        run_now(platform, oid)
    return len(ids)


def live(db, fn: StrataFunction) -> Operation | None:
    op = db.get(Operation, fn.last_operation_id) if fn.last_operation_id else None
    return op if op is not None and op.state not in TERMINAL_OPS else None


API_RUN[DEPLOY] = run_now
API_RUN[DELETE] = run_now
