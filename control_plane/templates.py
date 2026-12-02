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

import re
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import clock, errors
from .models import Backup, Project, Resource, Template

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


# Spec fields that name another entity by its ID. They are fixed when the entity is created (a
# PATCH can't change them) and must name an entity of the same project: from_branch a live branch
# of the same database, since the new database is copied from it. In a template, from_branch is
# template, or one changed by a PATCH, let a tenant copy another tenant's database (TM-MGMT-1, 2).
# template, or one changed by a PATCH, let a tenant copy another tenant's database (TM-MGMT-1, TM-MGMT-2).
REFERENCE_FIELDS = frozenset({"from_branch", "restore_from_backup"})
# Set by the platform itself (a restore into a new branch), never by a template or POST /resources.
SYSTEM_SET_FIELDS = frozenset({"restore_from_backup"})
_RAW_ID = re.compile(r"^[a-z]{2,12}_[0-9a-f]{20}$")


def reference_problem(db: Session, *, tenant_id: str, project_id: str, kind: str, parent_id: str | None,
                      spec: dict, self_id: str | None = None) -> str | None:
    """Why the ID-valued fields of `spec` don't name entities a new `kind` under `parent_id` may
    use, or None. Checked when the entity is requested and again just before the engine creates it
    (workflows.bring_up), so a value stored by any other path (an older template, a retried create)
    is checked where it matters."""
    src_id = spec.get("from_branch")
    if src_id not in (None, ""):  # absent or empty: a new, empty database
        src = db.get(Resource, src_id) if isinstance(src_id, str) else None
        if kind != "branch" or src is None or src.kind != "branch" or src.tenant_id != tenant_id \
                or src.project_id != project_id or src.parent_id != parent_id or src.deleted_at is not None \
                or src.id == self_id:
            return "from_branch must be a live branch of the same database"
    backup_id = spec.get("restore_from_backup")
    if backup_id not in (None, ""):
        b = db.get(Backup, backup_id) if isinstance(backup_id, str) else None
        if kind != "branch" or b is None or b.tenant_id != tenant_id or b.project_id != project_id:
            return "restore_from_backup must be a backup of this project"
    return None


def _template_entity_problem(registry, svc: str, kind: str, name: str, spec: dict) -> str | None:
    """A template entity's settings, checked as the engine checks them on create (unknown settings
    are refused). No plan: limits that depend on the plan are checked when a project uses it."""
    from .adapters.base import ActionRequest, Snapshot

    snap = Snapshot("res_" + "0" * 20, "", "", None, None, svc, kind, name, spec, {}, {}, "", "", 0.0, 1, {})
    problems = registry.get(svc).validate(ActionRequest("validate", "create", snap, None, ""))
    return "; ".join(problems) or None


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
    parents = {("database", "main"): "service:mercury", ("branch", "main"): "database:main",
               ("endpoint", "main-rw"): "branch:main"}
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
        rspec = r.get("spec") or {}
        if not isinstance(rspec, dict):
            raise errors.InvalidRequest(f"resource {name}: spec must be an object")
        for key, ref in rspec.items():
            if key in SYSTEM_SET_FIELDS:
                raise errors.InvalidRequest(f"resource {name}: {key} can't be set in a template")
            if key in REFERENCE_FIELDS:
                # Only a branch this template names, under the same database: never a raw ID.
                if kind != "branch" or not (isinstance(ref, str) and ref.startswith("branch:")):
                    raise errors.InvalidRequest(f"resource {name}: {key} must be \"branch:<name>\", a branch the "
                                                f"template names under the same database",
                                                next_step="A template can't refer to an existing entity by ID.")
                if ("branch", ref[7:]) not in names:
                    raise errors.InvalidRequest(f"resource {name}: {key} refers to unknown {ref}")
                if parents.get(("branch", ref[7:])) != parent:
                    raise errors.InvalidRequest(f"resource {name}: {key} must be a branch of the same database")
            elif isinstance(ref, str) and (ref.startswith("branch:") or _RAW_ID.match(ref)):
                raise errors.InvalidRequest(f"resource {name}: {key} can't refer to another entity")
        problem = _template_entity_problem(registry, svc, kind, name, rspec)
        if problem:
            raise errors.InvalidRequest(f"resource {name}: {problem}")
        names.add((kind, name))
        parents[(kind, name)] = parent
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
        for k, v in (r.get("spec") or {}).items():
            # A version published before references were checked may hold a raw ID: refused, never used.
            if k in REFERENCE_FIELDS and not (isinstance(v, str) and v.startswith("branch:")):
                raise errors.PermanentStepError(f"template entity {r['name']}: {k} must be \"branch:<name>\"",
                                                "validation")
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
