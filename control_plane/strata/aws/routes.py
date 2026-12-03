"""The AWS integration's API: /strata/v1/projects/{id}/aws (organization token).

  GET    .../aws                    the connection, its trust policy, linked resources (viewers)
  POST   .../aws:setup              start or change the set-up: preset, regions (owners)
  GET    .../aws/template           the CloudFormation template for this project (owners)
  PUT    .../aws                    connect a role ARN (verified with AssumeRole), session policy,
                                    regions, "any operation" (owners)
  POST   .../aws:verify             verify the role again (editors)
  DELETE .../aws                    disconnect (owners)
  POST   .../aws/resources          link a resource by ARN (editors); DELETE .../resources/{id}
  POST   .../aws/call               one AWS operation (editors; --reveal: owners; strata:CallAws)
  POST   .../aws/storage            ls, get, put on a linked S3 bucket (editors; put: strata:WriteAwsStorage)
  POST   .../aws/import             a CSV or Parquet file from a linked bucket into a table (editors)
  POST   .../aws/console            a 15-minute AWS console sign-in link (owners)

Every route but the read calls require_production_scope (the customer's account is the project's
production surroundings, like EC's Teradata system), and every change and every AWS call is audited.
"""
from __future__ import annotations

import base64
import json

from fastapi import APIRouter, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select

from ... import clock, errors, shared
from ...api.deps import CTX, DB
from ...models import StrataAwsConnection, StrataAwsResource, StrataMembership
from . import catalog, core

router = APIRouter(prefix="/strata/v1", tags=["strata"])

VERIFY_PER_HOUR = 20     # role verifications per project (probing role ARNs is slow work)
CONSOLE_PER_HOUR = 10    # console sign-in links per project
CALLS_PER_MINUTE = 120   # AWS operations per project


# Per project, across the region's replicas with CP_VALKEY_URL (control_plane/shared.py), else per
# API process. Functions' limits (functions/service.py) are these too, under "fn:" keys.
_limits = shared.Window("aws")


def _limit(key: str, limit: int, window_s: float, what: str) -> None:
    if not _limits.take(key, limit, window_s):
        raise errors.Throttled(f"too many {what} for this project just now", retry_after=60,
                               next_step="Wait a minute and try again.")


def _settings(request: Request):
    return request.app.state.platform.settings


def _enabled(request: Request) -> None:
    if not _settings(request).aws_trust_principal_arn:
        raise errors.Unavailable("the AWS integration isn't set up on this server",
                                 next_step="An operator sets CP_AWS_TRUST_PRINCIPAL_ARN (deploy/aws/README.md).")


def _project(db, ctx, project_id: str, level: int, action: str, *, production: bool = True):
    from ...api.projects import _project_for
    from ..dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, level, action)
    if production:
        require_production_scope(db, ctx, proj, action)
    return proj


def account_of(db, ctx) -> str:
    """The Strata account acting (for RoleSessionName and the strata-user tag); a /v1 identity
    that isn't a Strata member is named by its principal."""
    m = db.scalars(select(StrataMembership).where(StrataMembership.principal_id == ctx.principal_id)).first()
    return m.account_id if m is not None else (ctx.principal_id or "unknown")


def _conn(db, proj, *, verified: bool = True) -> StrataAwsConnection:
    c = core.owned(db, proj.id, proj.tenant_id)
    if c is None:
        raise errors.NotFound("this project isn't connected to an AWS account",
                              next_step="An owner connects one in Settings, Integrations, AWS.")
    if verified and (c.status != "verified" or not c.role_arn or c.verified_role_arn != c.role_arn):
        raise errors.Conflict("the project's AWS role isn't verified",
                              next_step="An owner pastes the role ARN in Settings, Integrations, AWS (or run "
                                        "`aws verify`).")
    return c


def _view(request: Request, db, proj, c: StrataAwsConnection | None) -> dict:
    s = _settings(request)
    out = {"configured": bool(s.aws_trust_principal_arn), "principal": s.aws_trust_principal_arn or None,
           "partitions": list(s.aws_partitions), "presets": ["readonly", "poweruser", "functions", "custom"],
           "regions": list(catalog.regions(c.partition if c else (s.aws_partitions or ("aws",))[0])),
           "console_pages": list(catalog.CONSOLE_PAGES), "connection": None, "resources": [],
           "allowed": {k: sorted(v) for k, v in catalog.DEFAULT_ALLOWED.items()}}
    if c is None:
        return out
    out["connection"] = {
        "external_id": c.external_id, "role_arn": c.role_arn, "account_id": c.account_id, "partition": c.partition,
        "regions": c.regions or [], "default_region": c.default_region, "preset": c.preset,
        "custom_policy": c.custom_policy, "session_policy": c.session_policy, "widened": c.widened,
        "functions": bool(c.functions or c.preset == "functions"),
        "status": c.status, "status_detail": c.status_detail,
        "verified_at": c.verified_at.isoformat() if c.verified_at else None,
        "role_name_prefix": core.ROLE_PREFIX,
        "trust_policy": core.trust_policy(s.aws_trust_principal_arn, c.external_id, proj.id),
        "template_path": f"/strata/v1/projects/{proj.id}/aws/template",
        "cloudformation_url": f"{catalog.SIGNIN[c.partition][1]}/cloudformation/home?region={c.default_region}"
                              "#/stacks/create",
    }
    out["resources"] = [_res_view(r) for r in db.scalars(
        select(StrataAwsResource).where(StrataAwsResource.project_id == proj.id).order_by(StrataAwsResource.created_at))]
    return out


def _res_view(r: StrataAwsResource) -> dict:
    return {"id": r.id, "arn": r.arn, "kind": r.kind, "name": r.name, "region": r.region, "label": r.label,
            "created_at": r.created_at.isoformat()}


@router.get("/projects/{project_id}/aws")
def get_aws(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    return _view(request, db, proj, core.owned(db, proj.id, proj.tenant_id))


class SetupIn(BaseModel):
    preset: str = Field(default="readonly", pattern=r"^(readonly|poweruser|functions|custom)$")
    functions: bool | None = None  # the template also makes the Functions resources (strata/functions)
    custom_policy: str | None = Field(default=None, max_length=20_000)
    default_region: str = "us-east-1"
    regions: list[str] | None = None
    partition: str = "aws"


def _regions(regions: list[str] | None, partition: str) -> list[str]:
    out = []
    for r in regions or []:
        core.check_region(r, partition)
        if r not in out:
            out.append(r)
    return out


@router.post("/projects/{project_id}/aws:setup")
def setup_aws(project_id: str, body: SetupIn, request: Request, db: DB, ctx: CTX):
    """Start connecting (or change the permissions preset): Strata generates the project's
    ExternalId once; the trust policy and template come back."""
    from ...authz import OWNER, audit

    _enabled(request)
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    if body.partition not in _settings(request).aws_partitions:
        raise errors.InvalidRequest(f"this server doesn't connect to the {body.partition} partition")
    region = core.check_region(body.default_region, body.partition)
    custom = core.check_policy(body.custom_policy, core.CUSTOM_POLICY_CHARS, "permissions policy") \
        if body.preset == "custom" else None
    if body.preset == "custom" and not custom:
        raise errors.InvalidRequest("a custom preset needs a permissions policy (JSON)")
    c = db.get(StrataAwsConnection, proj.id)
    if c is not None and c.tenant_id != proj.tenant_id:
        remove(db, proj.id)  # an earlier owner's connection (its account and role): never reused
        db.flush()
        c = None
    if c is None:
        c = StrataAwsConnection(project_id=proj.id, tenant_id=proj.tenant_id, external_id=core.new_external_id(),
                                partition=body.partition, created_by=ctx.principal_id)
        db.add(c)
    elif c.partition != body.partition and c.role_arn:
        raise errors.Conflict("disconnect the current role before changing the partition")
    c.partition, c.preset, c.custom_policy, c.default_region = body.partition, body.preset, custom, region
    if body.regions is not None:
        c.regions = _regions(body.regions, body.partition)
    if body.functions is not None or body.preset == "functions":
        c.functions = bool(body.functions) or body.preset == "functions"
    audit(db, ctx, "aws.setup", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", preset=body.preset,
          partition=body.partition)
    db.commit()
    return _view(request, db, proj, c)


@router.get("/projects/{project_id}/aws/template")
def aws_template(project_id: str, request: Request, db: DB, ctx: CTX):
    """The CloudFormation template that creates this project's role (JSON, served by Strata)."""
    from ...authz import OWNER

    _enabled(request)
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    c = _conn(db, proj, verified=False)
    doc = core.template(_settings(request).aws_trust_principal_arn, c.external_id, proj.id, proj.name, c.preset,
                        c.custom_policy, functions=bool(c.functions))
    return Response(json.dumps(doc, indent=2), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="strata-aws-{proj.id}.json"',
                             "X-Content-Type-Options": "nosniff"})


class ConnectIn(BaseModel):
    role_arn: str | None = Field(default=None, max_length=200)
    session_policy: str | None = Field(default=None, max_length=10_000)
    default_region: str | None = None
    regions: list[str] | None = None
    widened: bool | None = None


def _verify(request: Request, db, ctx, proj, c: StrataAwsConnection) -> dict:
    from ...authz import audit

    _limit(f"verify:{proj.id}", VERIFY_PER_HOUR, 3600, "role verifications")
    role_arn = c.role_arn
    db.commit()  # no transaction held open across the AWS calls
    try:
        who = core.verify(_settings(request), c, account_id=account_of(db, ctx), principal_id=ctx.principal_id)
    except errors.ControlPlaneError as exc:
        c = db.get(StrataAwsConnection, proj.id)
        c.status, c.status_detail, c.verified_role_arn, c.verified_at = "error", exc.message[:300], None, None
        audit(db, ctx, "aws.verify", tenant_id=proj.tenant_id, project_id=proj.id, result="error", role_arn=role_arn,
              reason=exc.message[:300])
        db.commit()
        raise
    c = db.get(StrataAwsConnection, proj.id)
    c.status, c.status_detail, c.account_id = "verified", None, who["account"]
    c.verified_role_arn, c.verified_at = role_arn, clock.now()
    audit(db, ctx, "aws.verify", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", role_arn=role_arn,
          aws_account=who["account"])
    db.commit()
    return who


@router.put("/projects/{project_id}/aws")
def connect_aws(project_id: str, body: ConnectIn, request: Request, db: DB, ctx: CTX):
    """Connect (or change) the role. A new role ARN or session policy is verified (AssumeRole with
    the project's ExternalId, then GetCallerIdentity) before anything can use it."""
    from ...authz import OWNER, audit

    _enabled(request)
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    c = _conn(db, proj, verified=False)
    changed = False
    if body.role_arn is not None:
        part, acct, _ = core.parse_role_arn(body.role_arn, _settings(request).aws_partitions)
        if part != c.partition:
            raise errors.InvalidRequest(f"the role is in {part}; this connection is set up for {c.partition}")
        if body.role_arn.strip() != c.role_arn:
            c.role_arn, c.account_id, changed = body.role_arn.strip(), acct, True
    if body.session_policy is not None:
        pol = core.check_policy(body.session_policy, core.SESSION_POLICY_CHARS, "session policy")
        from ..iam.aws import validate_session_policy

        validate_session_policy(pol)  # the AWS IAM grammar, strictly (control_plane/iam/policy.py)
        if pol != c.session_policy:
            c.session_policy, changed = pol, True
    if body.default_region is not None:
        c.default_region = core.check_region(body.default_region, c.partition)
    if body.regions is not None:
        c.regions = _regions(body.regions, c.partition)
    if body.widened is not None and body.widened != c.widened:
        c.widened = body.widened
        # Widening lets editors call any operation the role allows: its own audit event.
        audit(db, ctx, "aws.widen" if body.widened else "aws.narrow", tenant_id=proj.tenant_id, project_id=proj.id,
              result="ok")
    if changed:
        # A new role (or policy) is unusable until verified: no call runs on an unverified role,
        # and nothing cached for the old one is reused (TM-AWS-3, TM-AWS-8).
        c.status, c.verified_role_arn, c.verified_at = "pending", None, None
        core.cache.drop_project(proj.id)
    audit(db, ctx, "aws.connect", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", role_arn=c.role_arn,
          widened=c.widened)
    db.commit()
    if c.role_arn and (changed or c.status != "verified"):
        _verify(request, db, ctx, proj, c)
    return _view(request, db, proj, core.owned(db, proj.id, proj.tenant_id))


@router.post("/projects/{project_id}/aws:verify")
def verify_aws(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR

    _enabled(request)
    # It assumes the role and calls AWS with it: strata:CallAws, not a read of the project.
    proj = _project(db, ctx, project_id, EDITOR, "aws.verify")
    c = _conn(db, proj, verified=False)
    if not c.role_arn:
        raise errors.Conflict("no role ARN yet", next_step="An owner pastes it in Settings, Integrations, AWS.")
    who = _verify(request, db, ctx, proj, c)
    return {**_view(request, db, proj, core.owned(db, proj.id, proj.tenant_id)), "identity": who}


@router.delete("/projects/{project_id}/aws")
def disconnect_aws(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    c = _conn(db, proj, verified=False)
    remove(db, proj.id)
    core.cache.drop_project(proj.id)
    audit(db, ctx, "aws.disconnect", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", role_arn=c.role_arn)
    db.commit()
    return _view(request, db, proj, None)


def remove(db, project_id: str) -> bool:
    """The project's connection and linked resources (also when the project is deleted)."""
    c = db.get(StrataAwsConnection, project_id)
    for r in db.scalars(select(StrataAwsResource).where(StrataAwsResource.project_id == project_id)):
        db.delete(r)
    if c is not None:
        db.delete(c)
    core.cache.drop_project(project_id)
    return c is not None


def _creds(request: Request, db, ctx, c, *, fresh: bool = False) -> dict:
    return core.assume(_settings(request), c, account_id=account_of(db, ctx), principal_id=ctx.principal_id,
                       fresh=fresh)


class LinkIn(BaseModel):
    arn: str = Field(min_length=10, max_length=300)
    label: str | None = Field(default=None, max_length=100)


@router.post("/projects/{project_id}/aws/resources", status_code=201)
def link_resource(project_id: str, body: LinkIn, request: Request, db: DB, ctx: CTX):
    """Link a resource by ARN: its format is checked, and it's described through the role."""
    from ...authz import EDITOR, audit

    _enabled(request)
    proj = _project(db, ctx, project_id, EDITOR, "project.update")
    c = _conn(db, proj)
    res = core.parse_resource_arn(body.arn)
    if db.scalars(select(StrataAwsResource).where(StrataAwsResource.project_id == proj.id,
                                                  StrataAwsResource.arn == res["arn"])).first():
        raise errors.Conflict("that resource is already linked")
    if db.query(StrataAwsResource).filter(StrataAwsResource.project_id == proj.id).count() >= 100:
        raise errors.QuotaExceeded("at most 100 linked resources per project")
    db.commit()
    creds = _creds(request, db, ctx, c)
    info = core.describe_resource(_settings(request), c, creds, res)
    r = StrataAwsResource(tenant_id=proj.tenant_id, project_id=proj.id, arn=res["arn"], kind=res["kind"],
                          name=res["name"], region=info.get("region"), label=body.label or info.get("label"),
                          created_by=ctx.principal_id)
    db.add(r)
    audit(db, ctx, "aws.link", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", arn=res["arn"],
          kind=res["kind"])
    db.commit()
    return _res_view(r)


@router.delete("/projects/{project_id}/aws/resources/{resource_id}")
def unlink_resource(project_id: str, resource_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR, audit

    proj = _project(db, ctx, project_id, EDITOR, "project.update")
    r = db.get(StrataAwsResource, resource_id)
    if r is None or r.project_id != proj.id:
        raise errors.NotFound("linked resource not found")
    db.delete(r)
    audit(db, ctx, "aws.unlink", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", arn=r.arn)
    db.commit()
    return {"deleted": resource_id}


class CallIn(BaseModel):
    service: str = Field(pattern=catalog.SERVICE.pattern)
    operation: str = Field(pattern=catalog.OPERATION.pattern)
    args: list[str] | None = Field(default=None, max_length=200)
    params: dict | None = None
    region: str | None = None
    max_items: int = Field(default=core.MAX_ITEMS, ge=1, le=core.MAX_ITEMS)
    body_b64: str | None = Field(default=None, max_length=8 * 1024 ** 2)
    reveal: bool = False


@router.post("/projects/{project_id}/aws/call")
def call_aws(project_id: str, body: CallIn, request: Request, db: DB, ctx: CTX):
    """One AWS operation with the project's role. The default allow-list is read-mostly; an owner
    can widen the project to any operation the role allows. Secret-holding output fields are masked
    unless `reveal` (owners only, audited). Lambda and CloudWatch Logs operations reach the
    project's own functions only (confine.py).

    Organization IAM: every call is strata:CallAws (whatever the operation: a read-only guardrail
    refuses it, TM-IAM-12); one that changes something also needs the editor role itself, which an
    IAM Allow alone doesn't give."""
    from ...authz import EDITOR, OWNER, audit, deny, effective_level
    from . import confine

    _enabled(request)
    proj = _project(db, ctx, project_id, EDITOR, "aws.call")
    c = _conn(db, proj)
    if body.args and sum(len(a) for a in body.args) > 300_000:
        raise errors.InvalidRequest("the parameters are too long")
    flag = catalog.allowed(body.service, body.operation)
    if flag is None and not c.widened:
        raise errors.Forbidden(f"{body.service} {body.operation} isn't on this project's AWS allow-list",
                               next_step="An owner can allow any operation the role permits (Settings, "
                                         "Integrations, AWS).", policy="aws-allow-list")
    changes = catalog.mutating(body.service, body.operation)
    level, _ = effective_level(db, ctx, proj.tenant_id, proj.workspace_id, proj.id)
    if changes and level < EDITOR:
        deny(db, ctx, "aws.call", "editor-role", proj.tenant_id, proj.id, None)
        db.commit()
        raise errors.Forbidden(f"{body.service} {body.operation} changes something in the AWS account: it takes the "
                               "editor role", policy="editor-role")
    if body.reveal and level < OWNER:
        deny(db, ctx, "aws.reveal", "owner-only", proj.tenant_id, proj.id, None)
        db.commit()
        raise errors.Forbidden("only an owner can reveal secret values", policy="owner-only")
    scope = confine.scope_for(db, proj, c, owner=level >= OWNER)
    _limit(f"call:{proj.id}", CALLS_PER_MINUTE, 60, "AWS calls")
    data = None
    if body.body_b64 is not None:
        try:
            data = base64.b64decode(body.body_b64, validate=True)
        except ValueError:
            raise errors.InvalidRequest("body_b64 isn't base64") from None
    db.commit()
    creds = _creds(request, db, ctx, c)
    try:
        out = core.call(_settings(request), c, creds, body.service, body.operation, args=body.args,
                        params=body.params, region=body.region, max_items=body.max_items, body=data, reveal=body.reveal,
                        scope=scope)
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "aws.call", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
              service=body.service, operation=body.operation, region=body.region or c.default_region,
              changes=changes, reason=exc.message[:300])
        db.commit()
        raise
    audit(db, ctx, "aws.call", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", service=body.service,
          operation=body.operation, region=out["region"], changes=changes, revealed=body.reveal)
    db.commit()
    return {**out, "changes": changes}


def _linked_bucket(db, proj, uri: str) -> tuple[str, str]:
    bucket, key = core._s3_uri(uri)
    linked = db.scalars(select(StrataAwsResource).where(StrataAwsResource.project_id == proj.id,
                                                        StrataAwsResource.kind == "s3",
                                                        StrataAwsResource.name == bucket)).first()
    if linked is None:
        raise errors.Forbidden(f"s3://{bucket} isn't linked to this project",
                               next_step=f"Link it first: aws link arn:aws:s3:::{bucket}")
    return bucket, key


class StorageIn(BaseModel):
    action: str = Field(pattern=r"^(ls|get|put)$")
    uri: str = Field(min_length=6, max_length=1100)
    body_b64: str | None = Field(default=None, max_length=8 * 1024 ** 2)
    content_type: str | None = Field(default=None, max_length=200)


@router.post("/projects/{project_id}/aws/storage")
def aws_storage(project_id: str, body: StorageIn, request: Request, db: DB, ctx: CTX):
    """`storage ls|get|put s3://<linked bucket>/...`: small files, through the role. A put writes in
    the customer's account: strata:WriteAwsStorage (TM-IAM-12)."""
    from ...authz import EDITOR, audit

    _enabled(request)
    proj = _project(db, ctx, project_id, EDITOR, "aws.storage.write" if body.action == "put" else "project.read")
    c = _conn(db, proj)
    bucket, key = _linked_bucket(db, proj, body.uri)
    _limit(f"call:{proj.id}", CALLS_PER_MINUTE, 60, "AWS calls")
    db.commit()
    creds = _creds(request, db, ctx, c)
    s = _settings(request)
    if body.action == "ls":
        return core.call(s, c, creds, "s3", "ls", args=[f"s3://{bucket}/{key}"])
    if body.action == "get":
        if not key:
            raise errors.InvalidRequest("name a file: s3://bucket/path/file")
        data, ctype = core.read_object(c, creds, bucket, key, core.MAX_GET_BYTES)
        audit(db, ctx, "aws.storage.get", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", bucket=bucket,
              bytes=len(data))
        db.commit()
        return {"name": key.rsplit("/", 1)[-1], "content_type": ctype, "body_b64": base64.b64encode(data).decode(),
                "size": len(data)}
    if not key or key.endswith("/"):
        raise errors.InvalidRequest("name the file to write: s3://bucket/path/file")
    try:
        data = base64.b64decode(body.body_b64 or "", validate=True)
    except ValueError:
        raise errors.InvalidRequest("body_b64 isn't base64") from None
    out = core.call(s, c, creds, "s3", "put-object", params={"Bucket": bucket, "Key": key,
                                                              **({"ContentType": body.content_type} if body.content_type else {})},
                    body=data)
    audit(db, ctx, "aws.storage.put", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", bucket=bucket,
          bytes=len(data))
    db.commit()
    return {"key": f"s3://{bucket}/{key}", "size": len(data), "etag": out["result"].get("ETag")}


class ImportIn(BaseModel):
    uri: str = Field(min_length=6, max_length=1100)
    table: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
    format: str = Field(default="auto", pattern=r"^(auto|csv|parquet)$")
    branch: str | None = Field(default=None, max_length=63)


@router.post("/projects/{project_id}/aws/import")
def aws_import(project_id: str, body: ImportIn, request: Request, db: DB, ctx: CTX):
    """Load a CSV or Parquet object from a linked bucket into a table, as the SQL editor would
    (the project's owner role), creating the table (row-level security on) if it doesn't exist."""
    from ...authz import EDITOR, audit
    from ..dataplane import project_db_waiting
    from . import importer

    _enabled(request)
    proj = _project(db, ctx, project_id, EDITOR, "credentials.reveal")
    from ...keys import require_key

    require_key(db, proj.tenant_id)
    c = _conn(db, proj)
    bucket, key = _linked_bucket(db, proj, body.uri)
    if not key:
        raise errors.InvalidRequest("name the file: s3://bucket/path/file.csv")
    fmt = body.format if body.format != "auto" else ("parquet" if key.lower().endswith((".parquet", ".pq")) else "csv")
    db.commit()
    creds = _creds(request, db, ctx, c)
    data, _ = core.read_object(c, creds, bucket, key, core.MAX_IMPORT_BYTES)
    pdb = project_db_waiting(request, db, proj.id, body.branch)
    try:
        out = importer.load(pdb, body.table, data, fmt)
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "aws.import", tenant_id=proj.tenant_id, project_id=proj.id, result="error", bucket=bucket,
              table=body.table, reason=exc.message[:300])
        db.commit()
        raise
    audit(db, ctx, "aws.import", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", bucket=bucket,
          table=body.table, rows=out["rows"], created=out["created"], bytes=len(data), branch=body.branch or "main")
    db.commit()
    return {**out, "source": f"s3://{bucket}/{key}", "format": fmt, "bytes": len(data)}


class ConsoleIn(BaseModel):
    page: str = "home"
    region: str | None = None


@router.post("/projects/{project_id}/aws/console")
def aws_console(project_id: str, body: ConsoleIn, request: Request, db: DB, ctx: CTX):
    """A sign-in link to the AWS console as the project's role, for 15 minutes. Owners only. The
    link is a credential: it's in this reply only, never logged or audited (the audit records that
    one was made)."""
    from ...authz import OWNER, audit

    _enabled(request)
    proj = _project(db, ctx, project_id, OWNER, "credentials.reveal")
    c = _conn(db, proj)
    region = core.check_region(body.region or c.default_region, c.partition, c.regions or None)
    _limit(f"console:{proj.id}", CONSOLE_PER_HOUR, 3600, "console sign-ins")
    db.commit()
    creds = _creds(request, db, ctx, c, fresh=True)
    s = _settings(request)
    issuer = s.public_url or "strata"
    url = core.console_url(c, creds, body.page, region, issuer)
    audit(db, ctx, "aws.console", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", page=body.page,
          region=region)
    db.commit()
    return Response(json.dumps({"url": url, "expires_in_s": core.DURATION_S}), media_type="application/json",
                    headers={"Cache-Control": "no-store"})
