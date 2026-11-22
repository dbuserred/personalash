"""Project templates (PRJ-05) and environments (PRJ-06)."""
import uuid

from control_plane import clock
from tests.conftest import auth


def _norm(dev, pid):
    """What a project is made of, independent of IDs and timestamps."""
    by_id = {r["id"]: r for r in dev.resources(pid)}
    out = set()
    for r in by_id.values():
        parent = by_id.get(r["parent_id"])
        out.add((r["service"], r["kind"], r["name"], parent["name"] if parent else None,
                 tuple(sorted((k, str(v)) for k, v in r["requested"].items() if k != "from_branch")), r["state"]))
    return out


def test_template_gives_the_same_project_as_enabling_one_by_one(client, dev, run):
    """PRJ-05 acceptance: creating from a template yields the same services and configuration as
    enabling them one by one."""
    r = client.post("/v1/projects", headers=dev.headers(key=uuid.uuid4().hex),
                    json={"workspace_id": dev.workspace_id, "name": "from-template", "template": "web-app"})
    assert r.status_code == 202, r.text
    run()
    a = r.json()["project"]["id"]
    assert dev.op(r.json()["operation"]["id"])["state"] == "succeeded"

    b, _ = dev.create_project("by-hand", run=run)
    for svc in ("auth", "data_api", "storage"):
        assert client.post(f"/v1/projects/{b}/services", json={"service": svc}, headers=dev.h).status_code == 202
        run()
    storage = dev.one(b, "service", "storage")
    client.post(f"/v1/projects/{b}/resources", headers=dev.h, json={
        "service": "storage", "kind": "bucket", "name": "uploads", "parent_id": storage["id"], "spec": {}})
    client.patch(f"/v1/projects/{b}", json={"idle_window_s": 600}, headers=dev.h)
    run()

    assert _norm(dev, a) == _norm(dev, b)
    pa = client.get(f"/v1/projects/{a}", headers=dev.h).json()
    pb = client.get(f"/v1/projects/{b}", headers=dev.h).json()
    assert pa["policy"] == pb["policy"] == {"idle_window_s": 600}
    assert pa["template"]["name"] == "web-app" and pa["template"]["version"] == 1 and pb["template"] is None


def test_tenant_templates_are_versioned_and_private(client, signup, run):
    """PRJ-05: tenants publish their own templates; each publish is a new, immutable version."""
    owner, other = signup(), signup()
    spec = {"services": ["auth"], "resources": [], "project_policy": {}}
    v1 = client.post(f"/v1/tenants/{owner.tenant_id}/templates", headers=owner.h,
                     json={"name": "team-stack", "spec": spec}).json()
    spec2 = {"services": ["auth", "storage"],
             "resources": [{"service": "storage", "kind": "bucket", "name": "assets", "spec": {}}]}
    v2 = client.post(f"/v1/tenants/{owner.tenant_id}/templates", headers=owner.h,
                     json={"name": "team-stack", "spec": spec2}).json()
    assert (v1["version"], v2["version"]) == (1, 2) and v1["spec"]["services"] == ["auth"]
    r = client.post("/v1/projects", headers=owner.headers(key=uuid.uuid4().hex), json={
        "workspace_id": owner.workspace_id, "name": "pinned", "template": "team-stack", "template_version": 1})
    run()
    pid = r.json()["project"]["id"]
    assert {s["service"] for s in owner.resources(pid, kind="service")} == {"mercury", "auth"}
    assert client.get(f"/v1/projects/{pid}", headers=owner.h).json()["template"]["version"] == 1
    # Another tenant can neither see nor use it.
    names = {t["name"] for t in client.get("/v1/templates", headers=other.h).json()["items"]}
    assert "team-stack" not in names and "web-app" in names
    r = client.post("/v1/projects", headers=other.headers(key=uuid.uuid4().hex), json={
        "workspace_id": other.workspace_id, "name": "x", "template": "team-stack"})
    assert r.status_code == 404
    assert client.get(f"/v1/templates/{v1['id']}", headers=other.h).status_code == 404


def test_bad_or_unentitled_templates_are_refused_before_anything_starts(client, dev, admin):
    bad = [
        {"services": ["data_api", "nope"]},
        {"services": [], "resources": [{"service": "storage", "kind": "bucket", "name": "b", "spec": {}}]},
        {"services": ["storage"], "resources": [{"service": "storage", "kind": "bucket", "name": "Bad Name"}]},
        {"services": [], "project_policy": {"plan": "committed"}},
    ]
    for spec in bad:
        r = client.post(f"/v1/tenants/{dev.tenant_id}/templates", headers=dev.h, json={"name": "bad", "spec": spec})
        assert r.status_code == 422, (spec, r.text)
    # A template within a paid plan's bounds is refused on the free plan, before acceptance.
    big = {"services": ["analytics"],
           "resources": [{"service": "analytics", "kind": "session", "name": "big", "spec": {"max_cu": 8}}]}
    assert client.post("/v1/platform/templates", headers=admin, json={"name": "big-analytics", "spec": big}
                       ).status_code == 201
    r = client.post("/v1/projects", headers=dev.headers(key=uuid.uuid4().hex), json={
        "workspace_id": dev.workspace_id, "name": "big", "template": "big-analytics"})
    assert r.status_code == 422 and "max_cu" in r.json()["error"]["message"]
    assert client.get("/v1/projects", headers=dev.h).json()["items"] == []


def test_template_with_branch_and_endpoint_refs(client, dev, run):
    """A platform template can add a development branch copied from main, with its own endpoint."""
    r = client.post("/v1/projects", headers=dev.headers(key=uuid.uuid4().hex), json={
        "workspace_id": dev.workspace_id, "name": "branched", "template": "postgres-dev-branch"})
    run()
    pid = r.json()["project"]["id"]
    dev_branch = dev.one(pid, "branch", "dev")
    main = dev.one(pid, "branch", "main")
    assert dev_branch["requested"]["from_branch"] == main["id"] and dev_branch["state"] == "ready"
    assert dev.one(pid, "endpoint", "dev-rw")["parent_id"] == dev_branch["id"]


# ---- environments ----------------------------------------------------------------------------------------

def _env(client, dev, pid, run, name="development", **kw):
    r = client.post(f"/v1/projects/{pid}/environments", headers=dev.headers(key=uuid.uuid4().hex),
                    json={"name": name, **kw})
    assert r.status_code == 202, r.text
    run()
    envs = {e["name"]: e for e in client.get(f"/v1/projects/{pid}/environments", headers=dev.h).json()["items"]}
    assert envs[name]["state"] == "ready", envs[name]
    return envs


def _reveal(client, dev_h, pid, ep):
    return client.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=dev_h)


def test_development_credential_cannot_reach_production(client, dev, run):
    """PRJ-06 acceptance: environments have distinct endpoints, credentials, identities and secrets;
    a development credential cannot reach production."""
    pid, _ = dev.create_project(run=run)
    envs = _env(client, dev, pid, run, from_environment="production", tier="development")
    prod, devel = envs["production"], envs["development"]
    assert prod["endpoint_id"] != devel["endpoint_id"] and prod["branch_id"] != devel["branch_id"]
    assert prod["endpoint"] != devel["endpoint"]

    # Data path: the development endpoint's credentials do not open production.
    dcred = _reveal(client, dev.h, pid, devel["endpoint_id"]).json()
    r = client.post("/v1/dataplane/connect", json={"endpoint_id": prod["endpoint_id"], "user": dcred["user"],
                                                  "password": dcred["password"]})
    assert r.status_code == 401
    r = client.post("/v1/dataplane/connect", json={"endpoint_id": devel["endpoint_id"], "user": dcred["user"],
                                                  "password": dcred["password"]})
    assert r.status_code in (200, 202)

    # Secrets per environment.
    client.put(f"/v1/projects/{pid}/environments/production/secrets/STRIPE_KEY", json={"value": "sk_live_1"},
               headers=dev.h)
    client.put(f"/v1/projects/{pid}/environments/development/secrets/STRIPE_KEY", json={"value": "sk_test_1"},
               headers=dev.h)

    # Management path: an identity bound to development sees only development.
    si = client.post(f"/v1/projects/{pid}/service-identities", headers=dev.h,
                     json={"name": "ci-dev", "role": "editor", "environment": "development"}).json()
    assert si["principal"]["environment_id"] == devel["id"]
    h = auth(si["token"])
    seen = {r["id"] for r in client.get(f"/v1/projects/{pid}/resources", headers=h).json()["items"]}
    assert devel["endpoint_id"] in seen and prod["endpoint_id"] not in seen and prod["branch_id"] not in seen
    assert client.get(f"/v1/projects/{pid}/resources/{prod['endpoint_id']}", headers=h).status_code == 404
    assert _reveal(client, h, pid, prod["endpoint_id"]).status_code == 404
    assert _reveal(client, h, pid, devel["endpoint_id"]).status_code == 200
    assert client.get(f"/v1/projects/{pid}/environments/production/secrets/STRIPE_KEY",
                      headers=h).status_code == 404
    assert client.get(f"/v1/projects/{pid}/environments/development/secrets/STRIPE_KEY",
                      headers=h).json()["value"] == "sk_test_1"
    assert [e["name"] for e in client.get(f"/v1/projects/{pid}/environments", headers=h).json()["items"]] == \
        ["development"]
    # It cannot create resources under production, nor act on the project as a whole.
    r = client.post(f"/v1/projects/{pid}/resources", headers=h, json={
        "service": "mercury", "kind": "endpoint", "name": "sneaky", "parent_id": prod["branch_id"],
        "spec": {"max_cu": 1}})
    assert r.status_code == 404
    r = client.post(f"/v1/projects/{pid}/resources", headers=h, json={
        "service": "mercury", "kind": "endpoint", "name": "dev-ro", "parent_id": devel["branch_id"],
        "spec": {"mode": "read_only", "max_cu": 1}})
    assert r.status_code == 202
    run()
    assert dev.one(pid, "endpoint", "dev-ro")["environment_id"] == devel["id"]
    assert client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=h).status_code == 403
    assert client.delete(f"/v1/projects/{pid}", headers=h).status_code == 403
    assert client.post(f"/v1/projects/{pid}/environments", json={"name": "x"}, headers=h).status_code == 403


def test_each_environments_usage_is_reported_separately(client, dev, run):
    """PRJ-06 acceptance: each environment's usage is reported separately, and they add up."""
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=dev.h)
    envs = _env(client, dev, pid, run)
    clock.advance(600)
    run()
    usage = {n: client.get(f"/v1/projects/{pid}/environments/{n}/usage", headers=dev.h).json()
             for n in envs}
    cu = {n: sum(line["quantity"] for line in u["lines"] if line["unit"] == "compute.cu_s") for n, u in usage.items()}
    assert cu["production"] > 500 and cu["development"] > 500  # both endpoints ran for ~600 s at 1 CU
    total = client.get(f"/v1/projects/{pid}/usage", headers=dev.h).json()
    project_cu = sum(line["quantity"] for line in total["lines"] if line["unit"] == "compute.cu_s")
    assert abs(project_cu - (cu["production"] + cu["development"])) < 1e-6


def test_environment_limits_bound_capacity_and_compute(client, paid_tenant, run):
    """PRJ-06: each environment has its own limits."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    envs = _env(client, corp, pid, run, name="staging", tier="staging",
                limits={"max_cu": 2, "compute_cap_cu_s": 1000})
    st = envs["staging"]
    r = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "mercury", "kind": "endpoint", "name": "huge", "parent_id": st["branch_id"],
        "spec": {"max_cu": 4}})
    assert r.status_code == 422 and "staging" in r.json()["error"]["message"]
    # Production is not bound by staging's limits.
    prod_branch = client.get(f"/v1/projects/{pid}/environments/production", headers=corp.h).json()["branch_id"]
    r = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "mercury", "kind": "endpoint", "name": "big-prod", "parent_id": prod_branch,
        "spec": {"max_cu": 4}})
    assert r.status_code == 202
    # Staging's compute cap: the running endpoint holds 1 CU x 900 s of it, so another is refused.
    r = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "mercury", "kind": "endpoint", "name": "second", "parent_id": st["branch_id"],
        "spec": {"max_cu": 1}})
    assert r.status_code == 402 and r.json()["error"]["scope"] == f"environment:{st['id']}"


def test_environment_delete_removes_its_branch_and_secrets_but_not_production(client, dev, run):
    pid, _ = dev.create_project(run=run)
    envs = _env(client, dev, pid, run)
    client.put(f"/v1/projects/{pid}/environments/development/secrets/K", json={"value": "v"}, headers=dev.h)
    assert client.delete(f"/v1/projects/{pid}/environments/production", headers=dev.h).status_code == 409
    r = client.delete(f"/v1/projects/{pid}/environments/development", headers=dev.h)
    assert r.status_code == 202
    run()
    names = [e["name"] for e in client.get(f"/v1/projects/{pid}/environments", headers=dev.h).json()["items"]]
    assert names == ["production"]
    live = {r["id"] for r in dev.resources(pid)}
    assert envs["development"]["branch_id"] not in live and envs["development"]["endpoint_id"] not in live
    assert envs["production"]["endpoint_id"] in live
