"""What the Functions API, the terminal and the assistant share: who may do what, creating and
changing a function (each change is a deploy operation), invoking it, and reading its logs.

Who may do what (TM-FN-*): viewers see the functions (not their code's secrets: custom environment
values are masked); editors create, change, deploy, invoke, read logs and delete; only an owner may
give a function the service_role key (or change the code or environment of one that has it) or a
public (AuthType NONE) Function URL. Everything but the reads calls require_production_scope: a
function runs against the project's production API.
"""
from __future__ import annotations

import base64
import json
import time

from sqlalchemy import func, select

from ... import clock, errors
from ...models import Operation, StrataAwsConnection, StrataFunction
from . import core as F
from . import templates as TPL
from .workflow import DELETE, DEPLOY, custom_env, live, run_now

MASK = "••••••••"
MAX_FUNCTIONS = 25            # per project
DEPLOYS_PER_HOUR = 60         # deploys and deletes per project (per region with Valkey, else per API process)
INVOKES_PER_MINUTE = 30       # test invocations per project, likewise
LOGS_PER_MINUTE = 30          # log reads per project, likewise
URL_AUTH = (None, "AWS_IAM", "NONE")


def _aws_routes():
    from ..aws import routes as AR

    return AR


def project(db, ctx, project_id: str, level: int, action: str, *, production: bool = True):
    return _aws_routes()._project(db, ctx, project_id, level, action, production=production)


def limit(key: str, n: int, window_s: float, what: str) -> None:
    _aws_routes()._limit("fn:" + key, n, window_s, what)


def is_owner(db, ctx, proj) -> bool:
    from ...authz import OWNER, effective_level

    level, _ = effective_level(db, ctx, proj.tenant_id, proj.workspace_id, proj.id)
    return level >= OWNER


def require_owner(db, ctx, proj, what: str, action: str | None = None) -> None:
    """`what` is the refusal's wording; the audited action is `action`, or `what` with underscores
    (an audit action is at most 64 characters: audit_events.action)."""
    if not is_owner(db, ctx, proj):
        from ...authz import deny

        name = "functions." + (action or what.replace(" ", "_"))
        assert len(name) <= 64, name
        deny(db, ctx, name, "owner-only", proj.tenant_id, proj.id, None)
        db.commit()
        raise errors.Forbidden(f"only an owner can {what}", policy="owner-only",
                               next_step="Ask an owner of the project to do it.")


def aws_status(request, db, proj) -> dict:
    s = request.app.state.platform.settings
    from ..aws.core import owned as aws_owned

    c = aws_owned(db, proj.id, proj.tenant_id)
    out = {"configured": bool(s.aws_trust_principal_arn), "connected": False, "status": None, "account_id": None,
           "default_region": None, "regions": [], "functions_enabled": False,
           "settings_path": "settings#aws", "execution_role": F.execution_role(proj.id),
           "key_execution_role": F.execution_role(proj.id, service_role=True), "prefix": F.prefix(proj.id)}
    if c is not None:
        out.update(connected=bool(c.role_arn), status=c.status, account_id=c.account_id,
                   default_region=c.default_region, regions=list(c.regions or []),
                   functions_enabled=bool(c.functions or c.preset == "functions"), preset=c.preset)
    return out


def conn_for(db, proj) -> StrataAwsConnection:
    return _aws_routes()._conn(db, proj)


def get(db, proj, name: str) -> StrataFunction:
    fn = db.scalars(select(StrataFunction).where(StrataFunction.project_id == proj.id,
                                                 StrataFunction.name == (name or "").strip())).first()
    if fn is None:
        raise errors.NotFound(f"no function named {str(name)[:40]!r}", next_step="functions list")
    return fn


def op_view(op: Operation | None) -> dict | None:
    if op is None:
        return None
    return {"id": op.id, "type": op.type, "state": op.state, "progress": op.progress,
            "steps": [{"name": s["name"], "state": s["state"],
                       **({"last_error": s["last_error"]} if s.get("last_error") and s["state"] != "done" else {})}
                      for s in op.steps],
            "failure": ({"class": op.failure_class, "reason": op.failure_reason, "next_step": op.next_step}
                        if op.state in ("failed", "cancelled") else None),
            "result": op.result, "created_at": op.created_at.isoformat() if op.created_at else None}


def view(db, fn: StrataFunction, *, source: bool = False) -> dict:
    op = db.get(Operation, fn.last_operation_id) if fn.last_operation_id else None
    out = {"id": fn.id, "name": fn.name, "aws_name": fn.aws_name, "runtime": fn.runtime,
           "runtime_label": TPL.RUNTIMES[fn.runtime][2], "template": fn.template, "handler": fn.handler,
           "region": fn.region, "memory_mb": fn.memory_mb, "timeout_s": fn.timeout_s,
           # Values never leave the vault through a read (TM-FN-4); a change sends MASK to keep one.
           "env": {k: MASK for k in (fn.env_names or [])}, "service_role": fn.service_role,
           "service_role_secret": F.secret_name(fn.project_id) if fn.service_role else None,
           "url_auth": fn.url_auth, "url": fn.url, "url_auth_live": fn.url_auth_live,
           "schedule": fn.schedule, "schedule_active": bool(fn.schedule_rule_arn), "arn": fn.arn,
           "status": fn.status, "status_detail": fn.status_detail, "code_sha256": fn.code_sha256,
           "deployed_sha256": fn.deployed_sha256, "deployed": bool(fn.arn), "generation": fn.generation,
           "log_group": F.log_group(fn.aws_name), "operation": op_view(op),
           "last_invoked_at": fn.last_invoked_at.isoformat() if fn.last_invoked_at else None,
           "created_at": fn.created_at.isoformat() if fn.created_at else None,
           "updated_at": fn.updated_at.isoformat() if fn.updated_at else None}
    if source:
        out["source"] = fn.source
    return out


def _env_store(db, platform, proj, fn: StrataFunction, env: dict) -> None:
    from ...crypto import put_secret, rotate_secret, secret_ref
    from ...models import Secret

    fn.env_names = sorted(env)
    if not env and not fn.env_secret_ref:
        return
    value = json.dumps(env, sort_keys=True)
    sec = db.get(Secret, fn.env_secret_ref.split("/")[-1].split("#")[0]) if fn.env_secret_ref else None
    if sec is not None and sec.deleted_at is None:
        fn.env_secret_ref = secret_ref(rotate_secret(db, platform.vault, sec, value))
    else:
        sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                         name=f"function/{fn.id}/env", value=value)
        fn.env_secret_ref = secret_ref(sec)


def _url_base(request, proj) -> str:
    from ..dataplane import _url

    return _url(request, proj)


def submit(request, db, ctx, proj, fn: StrataFunction, type_: str) -> Operation:
    """Queue a deploy or delete and run it here (the API has Strata's AWS identity). Idempotent by
    function id, code hash and generation: the same request twice is one operation."""
    from ...api.common import _check_concurrency
    from ...operations import commit_or_replay, submit as submit_op
    from ..aws.routes import account_of

    if live(db, fn) is not None:
        raise errors.Conflict(f"{fn.name}: an earlier deploy or delete is still running",
                              next_step="Wait for it to finish (Operations page), then try again.")
    limit(f"deploy:{proj.id}", DEPLOYS_PER_HOUR, 3600, "deploys")
    _check_concurrency(db, proj.tenant_id)
    if type_ == DEPLOY:
        fn.generation = (fn.generation or 0) + 1
    platform = request.app.state.platform
    req = {"function_id": fn.id, "name": fn.aws_name, "code_sha256": fn.code_sha256, "generation": fn.generation}
    # The function's own id, not its name: a function re-created under a deleted one's name starts
    # again at generation 1 and must not replay (or clash with) the old function's operations.
    key = f"functions:{type_.rsplit('.', 1)[-1]}:{fn.id}:{fn.code_sha256[:16]}:{fn.generation}"
    params = {"_account": account_of(db, ctx), "_principal": ctx.principal_id,
              "strata_url": _url_base(request, proj)}
    op = submit_op(db, ctx, type=type_, tenant_id=proj.tenant_id, scope_id=proj.id, request=req,
                   ttl_hours=platform.settings.idempotency_ttl_hours, workspace_id=proj.workspace_id,
                   project_id=proj.id, idempotency_key=key, params=params)
    fn.last_operation_id = op.id
    fn.status, fn.status_detail = ("deploying" if type_ == DEPLOY else "deleting"), None
    won = commit_or_replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type=type_, request=req)
    if won is not None:
        return won
    run_now(platform, op.id)
    db.expire_all()
    return db.get(Operation, op.id)


def create(request, db, ctx, proj, body: dict) -> tuple[StrataFunction | None, Operation]:
    from ...authz import audit

    conn = conn_for(db, proj)
    name = F.check_name(body.get("name"))
    if db.scalars(select(StrataFunction.id).where(StrataFunction.project_id == proj.id,
                                                  StrataFunction.name == name)).first():
        raise errors.Conflict(f"a function named {name} already exists", next_step="Pick another name, or edit it.")
    if db.scalar(select(func.count()).select_from(StrataFunction).where(StrataFunction.project_id == proj.id)) \
            >= MAX_FUNCTIONS:
        raise errors.QuotaExceeded(f"at most {MAX_FUNCTIONS} functions per project")
    template = F.check_template(body.get("template") or "hello")
    runtime = F.check_runtime(body.get("runtime") or "nodejs22.x")
    source = F.check_source(body.get("source") or TPL.source(template, runtime))
    env = F.check_env(body.get("env"))
    url_auth = body.get("url_auth") or None
    if url_auth not in URL_AUTH:
        raise errors.InvalidRequest("url_auth is AWS_IAM, NONE or empty")
    if url_auth == "NONE":
        require_owner(db, ctx, proj, "make a function's URL public")
    if body.get("service_role"):
        require_owner(db, ctx, proj, "give a function the service_role key")
    schedule = F.check_schedule(body.get("schedule"))
    from ..aws import core as aws_core

    region = aws_core.check_region(body.get("region") or conn.default_region, conn.partition, conn.regions or None)
    fn = StrataFunction(tenant_id=proj.tenant_id, project_id=proj.id, name=name, aws_name=F.aws_name(proj.id, name),
                        runtime=runtime, template=template, handler=TPL.RUNTIMES[runtime][1], source=source,
                        code_sha256=F.code_sha256(F.build_zip(runtime, source)), region=region,
                        memory_mb=F.check_memory(int(body.get("memory_mb") or 128)),
                        timeout_s=F.check_timeout(int(body.get("timeout_s") or 10)), env_names=[],
                        service_role=bool(body.get("service_role")), url_auth=url_auth, schedule=schedule,
                        status="pending", generation=0, created_by=ctx.principal_id)
    db.add(fn)
    db.flush()
    _env_store(db, request.app.state.platform, proj, fn, env)
    audit(db, ctx, "functions.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=fn.id, result="ok",
          function=fn.aws_name, template=template, runtime=runtime, service_role=fn.service_role,
          url_auth=url_auth, schedule=schedule, env_names=fn.env_names)
    op = submit(request, db, ctx, proj, fn, DEPLOY)
    return db.get(StrataFunction, fn.id), op


def update(request, db, ctx, proj, fn: StrataFunction, body: dict) -> Operation:
    """Change any of source, env, memory_mb, timeout_s, url_auth, schedule, service_role (only the
    keys given), then deploy. env replaces the whole set; a value of MASK keeps the current one."""
    from ...authz import audit

    conn_for(db, proj)
    # Owner powers first, before anything changes (a refusal is audited and committed).
    if "url_auth" in body and body["url_auth"] == "NONE" and fn.url_auth != "NONE":
        require_owner(db, ctx, proj, "make a function's URL public")
    if body.get("service_role") and not fn.service_role:
        require_owner(db, ctx, proj, "give a function the service_role key")
    if fn.service_role and body.get("service_role") is not False:
        # Its code runs as the role that reads the key (TM-FN-9): new code, or a new environment
        # (NODE_OPTIONS, PYTHONSTARTUP... are code too), is the owner's to give it.
        new_src = body.get("source") is not None and body["source"] != fn.source
        new_env = body.get("env") is not None and dict(body["env"]) != {k: MASK for k in (fn.env_names or [])}
        if new_src or new_env:
            require_owner(db, ctx, proj, "change the code or environment of a function that has the service_role key",
                          "change_keyed_function")
    changed = []
    if "source" in body and body["source"] is not None:
        src = F.check_source(body["source"])
        if src != fn.source:
            fn.source, fn.code_sha256 = src, F.code_sha256(F.build_zip(fn.runtime, src))
            changed.append("source")
    if body.get("env") is not None:
        old = custom_env(db, request.app.state.platform.vault, fn)
        new = {k: (old.get(k, "") if v == MASK else v) for k, v in dict(body["env"]).items()}
        new = F.check_env(new)
        if new != old:
            _env_store(db, request.app.state.platform, proj, fn, new)
            changed.append("env")
    if body.get("memory_mb") is not None:
        fn.memory_mb = F.check_memory(int(body["memory_mb"]))
        changed.append("memory_mb")
    if body.get("timeout_s") is not None:
        fn.timeout_s = F.check_timeout(int(body["timeout_s"]))
        changed.append("timeout_s")
    if "url_auth" in body:
        ua = body["url_auth"] or None
        if ua not in URL_AUTH:
            raise errors.InvalidRequest("url_auth is AWS_IAM, NONE or empty")
        if ua == "NONE" and fn.url_auth != "NONE":
            audit(db, ctx, "functions.url.public", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=fn.id,
                  result="ok", function=fn.aws_name)
        if ua != fn.url_auth:
            fn.url_auth = ua
            changed.append("url_auth")
    if "schedule" in body:
        sch = F.check_schedule(body["schedule"])
        if sch != fn.schedule:
            fn.schedule = sch
            changed.append("schedule")
    if body.get("service_role") is not None and bool(body["service_role"]) != fn.service_role:
        if body["service_role"]:
            audit(db, ctx, "functions.service_role.enable", tenant_id=proj.tenant_id, project_id=proj.id,
                  resource_id=fn.id, result="ok", function=fn.aws_name)
        fn.service_role = bool(body["service_role"])
        changed.append("service_role")
    audit(db, ctx, "functions.update", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=fn.id, result="ok",
          function=fn.aws_name, changed=changed)
    return submit(request, db, ctx, proj, fn, DEPLOY)


def delete(request, db, ctx, proj, fn: StrataFunction) -> Operation:
    from ...authz import audit

    if not fn.arn and not fn.url and not fn.schedule_rule_arn and live(db, fn) is None and not fn.service_role:
        # Never made in AWS: nothing to remove there.
        from .workflow import retire_env

        retire_env(db, fn)
        audit(db, ctx, "functions.deleted", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=fn.id,
              result="ok", function=fn.aws_name)
        db.delete(fn)
        db.commit()
        return None
    conn_for(db, proj)
    return submit(request, db, ctx, proj, fn, DELETE)


def _aws_error(exc, what: str) -> errors.ControlPlaneError:
    from botocore.exceptions import ClientError

    from .workflow import code_of, denied

    if not isinstance(exc, ClientError):
        return errors.Unavailable(f"AWS couldn't be reached ({type(exc).__name__})", retry_after=5)
    code, msg, status = code_of(exc)
    if denied(code, status):
        return errors.Forbidden(f"the project's AWS role may not {what} ({code})", next_step=F.UPDATE_STACK,
                                aws_error=code)
    if code in ("ResourceNotFoundException", "NotFoundException"):
        return errors.NotFound(f"AWS doesn't have it ({code})", next_step="Deploy the function again.", aws_error=code)
    if code in ("TooManyRequestsException", "ThrottlingException"):
        return errors.Throttled(f"AWS is throttling ({code})", retry_after=10, aws_error=code)
    return errors.InvalidRequest(f"AWS answered {code}" + (f": {msg}" if msg else ""), aws_error=code)


def _creds(request, db, ctx, conn) -> dict:
    db.commit()
    return _aws_routes()._creds(request, db, ctx, conn)


def invoke(request, db, ctx, proj, fn: StrataFunction, payload) -> dict:
    """Invoke once (RequestResponse) with a JSON payload; the result, the log tail (as plain text)
    and Lambda's REPORT figures. Payload 256 KB, result 1 MB (TM-FN-7, TM-AWS-9)."""
    from botocore.exceptions import BotoCoreError, ClientError

    from ...authz import audit
    from ..aws import core as aws_core

    conn = conn_for(db, proj)
    if not fn.arn:
        raise errors.Conflict(f"{fn.name} isn't deployed yet", next_step="Deploy it, then test it.")
    arn = F.check_arn(fn.arn, conn, proj.id)
    data = json.dumps(payload if payload is not None else {}).encode()
    if len(data) > F.MAX_PAYLOAD:
        raise errors.PayloadTooLarge(f"payloads up to {F.MAX_PAYLOAD // 1024} KB")
    limit(f"invoke:{proj.id}", INVOKES_PER_MINUTE, 60, "invocations")
    region, fid = fn.region, fn.id
    creds = _creds(request, db, ctx, conn)
    started = time.monotonic()
    try:
        out = aws_core.tenant_client(creds, "lambda", region).invoke(
            FunctionName=arn, InvocationType="RequestResponse", LogType="Tail", Payload=data)
        stream = out.get("Payload")
        raw = stream.read(F.MAX_RESULT + 1) if stream is not None else b""
    except (ClientError, BotoCoreError) as exc:
        e = _aws_error(exc, "invoke it (lambda:InvokeFunction)")
        audit(db, ctx, "functions.invoke", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=fid,
              result="error", reason=e.message[:300])
        db.commit()
        raise e from None
    elapsed = int((time.monotonic() - started) * 1000)
    truncated = len(raw) > F.MAX_RESULT
    raw = raw[:F.MAX_RESULT]
    try:
        result = json.loads(raw.decode()) if raw else None
    except (UnicodeDecodeError, ValueError):
        result = F.clean(raw.decode("utf-8", "replace"), F.MAX_RESULT)
    tail = ""
    if out.get("LogResult"):
        try:
            tail = base64.b64decode(out["LogResult"]).decode("utf-8", "replace")
        except ValueError:
            tail = ""
    fn = db.get(StrataFunction, fid)
    fn.last_invoked_at = clock.now()
    audit(db, ctx, "functions.invoke", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=fid, result="ok",
          function=fn.aws_name, status_code=out.get("StatusCode"), function_error=out.get("FunctionError"),
          payload_bytes=len(data))
    db.commit()
    return {"status_code": out.get("StatusCode"), "function_error": out.get("FunctionError"),
            "result": result, "truncated": truncated, "logs": F.clean(tail, 8192), "round_trip_ms": elapsed,
            **F.report(tail)}


def logs(request, db, ctx, proj, fn: StrataFunction, *, minutes: int = 60, limit_n: int = 100,
         next_token: str | None = None, start_ms: int | None = None) -> dict:
    """CloudWatch Logs FilterLogEvents on the function's log group: the last `minutes` (at most a
    day), `limit_n` events (at most 500) a page, each message plain text and capped (TM-FN-6)."""
    from botocore.exceptions import BotoCoreError, ClientError

    from ..aws import core as aws_core

    conn = conn_for(db, proj)
    minutes = max(1, min(int(minutes or 60), F.MAX_LOG_MINUTES))
    limit_n = max(1, min(int(limit_n or 100), F.MAX_LOG_EVENTS))
    if next_token is not None and len(next_token) > 2048:
        raise errors.InvalidRequest("next_token is too long")
    limit(f"logs:{proj.id}", LOGS_PER_MINUTE, 60, "log reads")
    group, region = F.log_group(fn.aws_name), fn.region
    now_ms = int(time.time() * 1000)
    start = max(int(start_ms), now_ms - F.MAX_LOG_MINUTES * 60_000) if start_ms else now_ms - minutes * 60_000
    creds = _creds(request, db, ctx, conn)
    kw = {"logGroupName": group, "startTime": start, "limit": limit_n}
    if next_token:
        kw["nextToken"] = next_token
    try:
        out = aws_core.tenant_client(creds, "logs", region).filter_log_events(**kw)
    except ClientError as exc:
        from .workflow import missing

        if missing(exc):
            return {"log_group": group, "events": [], "next_token": None,
                    "note": "No logs yet: Lambda writes them on the first invocation."}
        raise _aws_error(exc, "read its logs (logs:FilterLogEvents)") from None
    except BotoCoreError as exc:
        raise _aws_error(exc, "read its logs") from None
    events = []
    for e in (out.get("events") or [])[:limit_n]:
        ts = int(e.get("timestamp") or 0)
        from datetime import datetime, timezone

        events.append({"timestamp": datetime.fromtimestamp(ts / 1000, timezone.utc).isoformat(), "ts": ts,
                       "message": F.clean(e.get("message") or "", F.MAX_LOG_MESSAGE).rstrip("\n"),
                       "stream": F.clean(e.get("logStreamName") or "", 200)})
    return {"log_group": group, "events": events, "next_token": out.get("nextToken"), "minutes": minutes}


def remove(db, project_id: str) -> None:
    """A deleted project's function rows and their environment secrets (its Lambda functions stay in
    the customer's account, like the role: delete them there)."""
    from .workflow import retire_env

    for fn in db.scalars(select(StrataFunction).where(StrataFunction.project_id == project_id)):
        retire_env(db, fn)
        db.delete(fn)
