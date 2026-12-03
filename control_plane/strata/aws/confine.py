"""What `POST /aws/call` may touch in Lambda and CloudWatch Logs: the project's own functions only.

The project's role can often see more than the project's functions (the readonly and poweruser
presets are account-wide, and one AWS account can serve several projects), so Strata itself
confines `lambda` and `logs` operations to resources named with the project's prefix
(TM-AWS-11, TM-FN-1):

  lambda  every function an operation names (FunctionName, a function ARN in Resource) is
          strata-<short>-*, in the connected account; layers likewise. list-functions is answered
          with the project's functions only; an operation that names no function of the project
          (event source mappings by UUID, code signing configs, ...) is refused.
          No operation may name an execution role (Role): Strata picks it (TM-FN-9).
          Changing the code or configuration of a function an owner gave the service_role key
          takes an owner (the change would run as the role that reads the key).
  logs    every log group an operation names is /aws/lambda/strata-<short>-*; describe-log-groups
          without a prefix gets that prefix; an operation that names no log group (get-query-results
          by query ID, ...) is refused.

Anything outside is answered as not found, the same whether it exists or not.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ... import errors

CONFINED = frozenset({"lambda", "logs"})
INVOKES = frozenset({"invoke", "invoke-async", "invoke-with-response-stream"})
LAMBDA_ACCOUNT_READS = frozenset({"list-functions", "get-account-settings"})
FN_KEYS = ("FunctionName", "Resource", "FunctionArn")
LAYER_KEYS = ("LayerName",)
LOG_KEYS = ("logGroupName", "logGroupIdentifier", "sourceLogGroupName", "resourceArn", "resourceIdentifier")
LOG_LIST_KEYS = ("logGroupNames", "logGroupIdentifiers")


@dataclass(frozen=True)
class Scope:
    fn_prefix: str                 # strata-<short>-
    account: str | None            # the connected account
    owner: bool = False            # the caller is an owner of the project
    protected: frozenset = field(default_factory=frozenset)   # AWS names of functions with the service_role key

    @property
    def log_prefix(self) -> str:
        return "/aws/lambda/" + self.fn_prefix


def scope_for(db, proj, conn, *, owner: bool) -> Scope:
    from sqlalchemy import select

    from ...models import StrataFunction
    from ..functions import core as F

    protected = frozenset(db.scalars(select(StrataFunction.aws_name).where(StrataFunction.project_id == proj.id,
                                                                           StrataFunction.service_role.is_(True))))
    return Scope(fn_prefix=F.prefix(proj.id), account=conn.account_id, owner=owner, protected=protected)


def _not_found(service: str, what: str) -> errors.NotFound:
    return errors.NotFound(f"{service}: {what[:120]!r} isn't one of this project's resources",
                           next_step="Through Strata, Lambda and CloudWatch Logs operations reach this project's "
                                     "own functions only (named strata-<project>-...).")


def _lambda_name(value: str, kind: str) -> tuple[str | None, str | None]:
    """(name, account) of a function or layer given by name, partial ARN or ARN."""
    s = str(value or "")
    parts = s.split(":")
    if s.startswith("arn:"):
        if len(parts) < 7 or parts[2] != "lambda" or parts[5] != kind:
            return None, None
        return parts[6], parts[4]
    if len(parts) >= 3 and parts[1] == kind:      # 123456789012:function:name[:qualifier]
        return parts[2], parts[0]
    return parts[0], None                         # name[:qualifier]


def _log_group(value: str) -> tuple[str | None, str | None]:
    s = str(value or "")
    if s.startswith("arn:"):
        parts = s.split(":", 6)                   # arn:aws:logs:region:account:log-group:NAME[:*]
        if len(parts) < 7 or parts[2] != "logs" or parts[5] != "log-group":
            return None, None
        name = parts[6]
        return (name[:-2] if name.endswith(":*") else name), parts[4]
    return s, None


def _mine(name: str | None, account: str | None, prefix: str, scope: Scope) -> bool:
    return bool(name) and name.startswith(prefix) and len(name) > len(prefix) \
        and (account is None or account == scope.account)


def check(service: str, operation: str, params: dict, scope: Scope, *, read_only: bool) -> dict:
    """Refuse (404) an operation outside the project's functions; returns the parameters to send."""
    if service not in CONFINED:
        return params
    if service == "lambda":
        return _check_lambda(operation, params, scope, read_only)
    return _check_logs(operation, params, scope)


def _check_lambda(operation: str, params: dict, scope: Scope, read_only: bool) -> dict:
    if "Role" in params:
        raise errors.Forbidden("Strata picks a function's execution role: no operation here may name one",
                               next_step="Deploy functions from the Functions page (or `functions deploy`).",
                               policy="functions-execution-role")
    names = []
    for key in FN_KEYS:
        if key in params:
            name, acct = _lambda_name(params[key], "function")
            if not _mine(name, acct, scope.fn_prefix, scope):
                raise _not_found("lambda", str(params[key]))
            names.append(name)
    for key in LAYER_KEYS:
        if key in params:
            name, acct = _lambda_name(params[key], "layer")
            if not _mine(name, acct, scope.fn_prefix, scope):
                raise _not_found("lambda", str(params[key]))
            names.append(name)
    if not names and operation not in LAMBDA_ACCOUNT_READS:
        raise _not_found("lambda", operation)
    if not read_only and operation not in INVOKES and not scope.owner \
            and any(n in scope.protected for n in names):
        raise errors.Forbidden("only an owner can change a function that has the service_role key",
                               policy="owner-only", next_step="Ask an owner of the project to do it.")
    return params


def _check_logs(operation: str, params: dict, scope: Scope) -> dict:
    p = dict(params)
    if operation == "describe-log-groups" and not any(k in p for k in ("logGroupNamePrefix", "logGroupNamePattern",
                                                                         "logGroupIdentifiers")):
        p["logGroupNamePrefix"] = scope.log_prefix
    if "logGroupNamePattern" in p:
        raise _not_found("logs", str(p["logGroupNamePattern"]))
    groups = []
    if "logGroupNamePrefix" in p:
        if not str(p["logGroupNamePrefix"]).startswith(scope.log_prefix):
            raise _not_found("logs", str(p["logGroupNamePrefix"]))
        groups.append(p["logGroupNamePrefix"])
    for key in LOG_KEYS:
        if key in p:
            name, acct = _log_group(p[key])
            if not _mine(name, acct, scope.log_prefix, scope):
                raise _not_found("logs", str(p[key]))
            groups.append(name)
    for key in LOG_LIST_KEYS:
        values = p.get(key) or []
        for v in values if isinstance(values, list) else [values]:
            name, acct = _log_group(v)
            if not _mine(name, acct, scope.log_prefix, scope):
                raise _not_found("logs", str(v))
            groups.append(name)
    if not groups:
        raise _not_found("logs", operation)
    return p


def filter_output(service: str, operation: str, out, scope: Scope):
    """What an account-wide listing answers, cut to the project's own resources."""
    if not isinstance(out, dict):
        return out
    if service == "lambda" and operation == "list-functions" and isinstance(out.get("Functions"), list):
        return {**out, "Functions": [f for f in out["Functions"] if isinstance(f, dict)
                                     and _mine(f.get("FunctionName"), None, scope.fn_prefix, scope)]}
    if service == "logs" and operation == "describe-log-groups" and isinstance(out.get("logGroups"), list):
        return {**out, "logGroups": [g for g in out["logGroups"] if isinstance(g, dict)
                                     and _mine(g.get("logGroupName"), None, scope.log_prefix, scope)]}
    return out
