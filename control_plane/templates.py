"""Project templates (PRJ-05).

A template names services to enable, entities to create and sample project configuration.
Versions are immutable: publishing a template again creates the next version, and a project
records the exact version it came from. The platform publishes templates; so can a tenant, for
its own members only.

Creating from a template runs the same steps as enabling each service and creating each entity
one at a time (`service.enable` and `resource.create` share `enable_service_step` and
`create_resource_step` below), so the result is the same either way.
"""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import clock, errors
from .models import Project, Resource, Template

PLATFORM = "platform"

# Published by the platform. Bump `version` and the spec together; earlier versions stay in the
# store, so projects created from them still name a version that exists.
PLATFORM_TEMPLATES = (
    {"name": "web-app", "version": 1,
     "description": "Postgres with app auth, a REST data API and file storage with an uploads bucket.",
     "spec": {"services": ["auth", "data_api", "storage"],
              "resources": [{"service": "storage", "kind": "bucket", "name": "uploads", "spec": {}}],
              "project_policy": {"idle_window_s": 600}}},
    {"name": "analytics-starter", "version": 1,
     "description": "Postgres plus an analytics service with a starter session.",
     "spec": {"services": ["analytics"],
              "resources": [{"service": "analytics", "kind": "session", "name": "starter",
                             "spec": {"max_cu": 1}}],
              "project_policy": {}}},
    {"name": "postgres-dev-branch", "version": 1,
     "description": "Postgres with a development branch and its own endpoint.",
     "spec": {"services": [],
              "resources": [
                  {"service": "mercury", "kind": "branch", "name": "dev", "parent": "database:main",
                   "spec": {"from_branch": "branch:main"}},
                  {"service": "mercury", "kind": "endpoint", "name": "dev-rw", "parent": "branch:dev",
                   "spec": {"mode": "read_write", "min_cu": 0, "max_cu": 1}}],
              "project_policy": {}}},
)


def ensure_platform_templates(db: Session) -> None:
    for t in PLATFORM_TEMPLATES:
        exists = db.scalars(select(Template.id).where(Template.publisher == PLATFORM, Template.name == t["name"],
                                                      Template.version == t["version"])).first()
        if not exists:
            db.add(Template(publisher=PLATFORM, name=t["name"], version=t["version"],
                            description=t["description"], spec=t["spec"], published_by="platform"))
    db.flush()


def validate_spec(spec: dict, registry) -> dict:
    """Structural checks at publish time. Entitlement is checked when a project uses it."""
    from .api.common import check_name

    if not isinstance(spec, dict):
        raise errors.InvalidRequest("a template spec is an object")
    services = list(spec.get("services") or [])
    resources = list(spec.get("resources") or [])
    policy = dict(spec.get("project_policy") or {})
    known = set(registry.names()) - {"workspace"}
    for s in services:
        if s not in known:
            raise errors.InvalidRequest(f"unknown service {s}", next_step=f"One of {sorted(known)}.")
        if s == "mercury":
            raise errors.InvalidRequest("mercury is part of every project; do not list it")
    enabled = {"mercury"}
    for s in services:
        missing = set(registry.get(s).manifest.dependencies) - enabled
        if missing:
            raise errors.InvalidRequest(f"{s} needs {sorted(missing)} listed before it")
        enabled.add(s)
    names = {("service", s) for s in enabled} | {("database", "main"), ("branch", "main"),
                                                 ("endpoint", "main-rw")}
    for r in resources:
        svc, kind, name = r.get("service"), r.get("kind"), r.get("name")
        if svc not in enabled:
            raise errors.InvalidRequest(f"resource {name} uses {svc}, which the template does not enable")
        k = registry.get(svc).manifest.kinds.get(kind)
        if k is None or kind == "service":
            raise errors.InvalidRequest(f"{svc} has no entity kind {kind}")
        check_name(name or "")
        parent = r.get("parent") or "service:" + svc
        pkind, _, pname = parent.partition(":")
        if pkind != (k.parent or "") or (pkind, pname) not in names:
            raise errors.InvalidRequest(f"resource {name}: parent must be an earlier {k.parent} "
                                        f"(\"{k.parent}:<name>\")")
        for key, ref in (r.get("spec") or {}).items():
            if isinstance(ref, str) and ref.startswith("branch:") and ("branch", ref[7:]) not in names:
                raise errors.InvalidRequest(f"resource {name}: {key} refers to unknown {ref}")
        names.add((kind, name))
    allowed_policy = {"idle_window_s", "require_approval"}
    if set(policy) - allowed_policy:
        raise errors.InvalidRequest(f"project_policy may set only {sorted(allowed_policy)}")
    return {"services": services, "resources": resources, "project_policy": policy}


def publish(db: Session, registry, *, publisher: str, name: str, description: str, spec: dict,
            by: str | None) -> Template:
    clean = validate_spec(spec, registry)
    latest = db.scalar(select(func.max(Template.version)).where(Template.publisher == publisher,
                                                                Template.name == name)) or 0
    t = Template(publisher=publisher, name=name, version=latest + 1, description=description, spec=clean,
                 published_by=by)
    db.add(t)
    db.flush()
    return t


def resolve(db: Session, tenant_id: str, name: str, version: int | None, publisher: str | None) -> Template:
    """A tenant sees the platform's templates and its own, never another tenant's."""
    ensure_platform_templates(db)
    publishers = [publisher] if publisher else [tenant_id, PLATFORM]
    if any(p not in (tenant_id, PLATFORM) for p in publishers):
        raise errors.NotFound("template not found")
    for pub in publishers:
        stmt = select(Template).where(Template.publisher == pub, Template.name == name)
        stmt = stmt.where(Template.version == version) if version else \
            stmt.where(Template.deprecated.is_(False)).order_by(Template.version.desc())
        t = db.scalars(stmt).first()
        if t is not None:
            return t
    raise errors.NotFound(f"template {name}{f' v{version}' if version else ''} not found",
                          next_step="GET /v1/templates lists the templates you can use.")


def check_entitled(db: Session, t: Template, plan, registry) -> None:
    from .api.projects import _validate_capacity

    for s in t.spec.get("services", []):
        if s not in plan.services:
            raise errors.Forbidden(f"template {t.name} enables {s}, which the {plan.name} plan does not include",
                                   next_step="Choose another template or upgrade.")
    for r in t.spec.get("resources", []):
        if registry.get(r["service"]).manifest.kinds[r["kind"]].compute:
            _validate_capacity(r.get("spec") or {}, plan)


def view(t: Template) -> dict:
    return {"id": t.id, "publisher": t.publisher, "name": t.name, "version": t.version,
            "description": t.description, "spec": t.spec, "deprecated": t.deprecated,
            "created_at": t.created_at.isoformat()}


# ---- the steps manual creation and templates share ------------------------------------------------------

def new_resource(db: Session, proj: Project, *, service: str, kind: str, name: str, parent: Resource,
                 spec: dict, registry, plan) -> Resource:
    """Build an entity exactly as POST /resources does, including expiry and environment."""
    from .workflows import uniq_key

    k = registry.get(service).manifest.kinds[kind]
    res = Resource(tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id, parent_id=parent.id,
                   service=service, kind=kind, name=name, spec=dict(spec), region=proj.region,
                   isolation=proj.isolation, uniq_key=uniq_key(proj.id, parent.id, kind, name),
                   adapter_version=registry.get(service).manifest.version, generation=1,
                   environment_id=parent.environment_id)
    ttl = spec.get("ttl_s") or (plan.branch_max_ttl_s if kind == "branch" and plan.branch_max_ttl_s else None)
    if kind == "branch" and plan.branch_max_ttl_s and ttl:
        ttl = min(int(ttl), plan.branch_max_ttl_s)  # a longer expiry can't outlive the plan's limit
    if k.expires and ttl:
        res.expires_at = clock.now() + timedelta(seconds=int(ttl))
    return res


def apply_step(w):
    """project.create, when given a template: enable its services in order, then create its
    entities, then apply its sample configuration. Each part is idempotent, so a retried step
    resumes where it stopped."""
    from .metering import project_plan
    from .workflows import _check_dependencies_of, bring_up, ensure_child

    tpl = w.op.request.get("template")
    if not tpl:
        return None
    proj = w.project()
    for svc in tpl["spec"].get("services", []):
        res = ensure_child(w, parent=None, service=svc, kind="service", name=svc, spec={})
        _check_dependencies_of(w, res)
        out = bring_up(w, res)
        if out is not None:
            return out
    plan = project_plan(w.db, proj)
    for r in tpl["spec"].get("resources", []):
        parent = _find(w, proj, r.get("parent") or f"service:{r['service']}", r["service"])
        spec = {k: (_find(w, proj, v, r["service"]).id if isinstance(v, str) and v.startswith("branch:") else v)
                for k, v in (r.get("spec") or {}).items()}
        from .workflows import uniq_key

        res = w.db.scalars(select(Resource).where(Resource.tenant_id == proj.tenant_id, Resource.uniq_key ==
                                                  uniq_key(proj.id, parent.id, r["kind"], r["name"]))).first()
        if res is None:
            res = new_resource(w.db, proj, service=r["service"], kind=r["kind"], name=r["name"], parent=parent,
                               spec=spec, registry=w.p.registry, plan=plan)
            w.db.add(res)
            w.db.flush()
        out = bring_up(w, res)
        if out is not None:
            return out
    if tpl["spec"].get("project_policy"):
        proj.policy = {**proj.policy, **tpl["spec"]["project_policy"]}
    proj.template = {"publisher": tpl["publisher"], "name": tpl["name"], "version": tpl["version"],
                     "id": tpl["id"]}
    w.log(f"applied template {tpl['name']} v{tpl['version']}")
    return None


def _find(w, proj: Project, ref: str, service: str) -> Resource:
    kind, _, name = ref.partition(":")
    stmt = select(Resource).where(Resource.project_id == proj.id, Resource.kind == kind, Resource.name == name,
                                  Resource.deleted_at.is_(None))
    if kind == "service":
        stmt = stmt.where(Resource.service == name)
    res = w.db.scalars(stmt).first()
    if res is None:
        raise errors.PermanentStepError(f"template refers to {ref}, which does not exist", "validation")
    return res
