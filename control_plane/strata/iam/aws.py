"""The AWS card's guardrails: what bounds Strata in the customer's own AWS account.

Strata's access to a customer's account is the role StrataAccess-<project> (strata/aws). What it can
do there is the intersection of, all in the customer's hands:
  * the role's own policies (the template's preset, or the customer's policy),
  * the role's permissions boundary (the template's optional PermissionsBoundary parameter),
  * AWS Organizations SCPs on the account and RCPs on its resources,
  * the session policy Strata passes on every AssumeRole (the project's, set on the AWS card; it
    can only narrow).
This module shows them: the session policy Strata uses, validated as AWS IAM JSON; the role's
attached and inline policies and boundary, read through the role itself (iam:GetRole,
iam:ListAttachedRolePolicies, iam:ListRolePolicies: read-only, and only if the role may call them);
and where to see IAM Access Analyzer's findings.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Request

from ... import errors
from ...api.deps import CTX, DB
from ...iam import catalog as C
from ...iam import policy as P

router = APIRouter(prefix="/strata/v1", tags=["strata aws"])

SCP_EXAMPLE = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "StrataReadOnlyEverywhere", "Effect": "Deny",
        "NotAction": ["s3:Get*", "s3:List*", "lambda:InvokeFunction", "sts:GetCallerIdentity"],
        "Resource": "*",
        "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/StrataAccess-*"}}}],
}


def validate_session_policy(text: str | None) -> list[dict]:
    """Strict AWS IAM grammar for the AWS card's session policy (any service's actions; at most
    2048 packed characters, AWS's limit). Raises with every finding on an error."""
    if text is None or not str(text).strip():
        return []
    doc, findings = P.validate(str(text), C.aws_catalog(), max_chars=2048)
    if doc is None:
        errs = [f for f in findings if f.severity == "error"]
        e = errs[0]
        raise errors.InvalidRequest(f"the session policy isn't valid AWS IAM JSON: {e.message}"
                                    + (f" (line {e.line})" if e.line else ""), findings=[f.view() for f in findings])
    return [f.view() for f in findings]


def _analyzer_url(partition: str, region: str) -> str:
    from ..aws import catalog

    base = catalog.SIGNIN.get(partition, catalog.SIGNIN["aws"])[1]
    return f"{base}/access-analyzer/home?region={region}#/findings"


@router.get("/projects/{project_id}/aws/guardrails")
def guardrails(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import VIEWER
    from ..aws.routes import _project

    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    from ..aws.core import owned as aws_owned

    c = aws_owned(db, proj.id, proj.tenant_id)
    if c is None:
        raise errors.NotFound("this project isn't connected to an AWS account")
    session = json.loads(c.session_policy) if c.session_policy else None
    return {
        "session_policy": session,
        "session_policy_chars": len(c.session_policy or ""),
        "session_policy_limit": 2048,
        "effective": ("What Strata can do = the role's policies ∩ its permissions boundary ∩ your SCPs and RCPs"
                      + (" ∩ this session policy" if session else "") + ". Each can only narrow the others."),
        "assume_role": {"RoleArn": c.role_arn, "DurationSeconds": 900, "ExternalId": "(this project's)",
                        "Tags": ["strata-project", "strata-user"], "Policy": "the session policy" if session else None},
        "access_analyzer_url": _analyzer_url(c.partition, c.default_region),
        "scp_example": SCP_EXAMPLE,
        "template_parameters": ["RoleNameSuffix", "PermissionsBoundary"],
    }


@router.post("/projects/{project_id}/aws/role:inspect")
def inspect_role(project_id: str, request: Request, db: DB, ctx: CTX):
    """The role's attached and inline policy names and its boundary, read through the role
    (read-only; it needs iam:GetRole, iam:ListAttachedRolePolicies and iam:ListRolePolicies on
    itself, which ReadOnlyAccess includes). Nothing is changed."""
    from botocore.exceptions import BotoCoreError, ClientError

    from ...authz import EDITOR, audit
    from ..aws import core
    from ..aws.routes import _conn, _creds, _enabled, _project

    _enabled(request)
    proj = _project(db, ctx, project_id, EDITOR, "project.read", production=False)
    c = _conn(db, proj)
    creds = _creds(request, db, ctx, c)
    name = c.role_arn.rsplit("/", 1)[-1]
    out = {"role_arn": c.role_arn, "permitted": True, "attached": [], "inline": [], "boundary": None,
           "access_analyzer_url": _analyzer_url(c.partition, c.default_region)}
    try:
        iam = core.tenant_client(creds, "iam", "us-east-1" if c.partition == "aws" else c.default_region)
        role = iam.get_role(RoleName=name).get("Role", {})
        pb = role.get("PermissionsBoundary") or {}
        out["boundary"] = pb.get("PermissionsBoundaryArn")
        out["max_session_s"] = role.get("MaxSessionDuration")
        out["attached"] = [{"name": p.get("PolicyName"), "arn": p.get("PolicyArn")} for p in
                           iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", [])[:50]]
        out["inline"] = list(iam.list_role_policies(RoleName=name).get("PolicyNames", [])[:50])
    except ClientError as exc:
        out.update({"permitted": False, "error": core._client_error(exc)[0]})
    except BotoCoreError:
        raise errors.Unavailable("AWS IAM couldn't be reached", retry_after=10) from None
    audit(db, ctx, "aws.role_inspect", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          permitted=out["permitted"])
    db.commit()
    return out
