"""API-01: every client is a client of one published API, through public and private endpoints, and a
client pinned to the previous revision keeps working unchanged."""
import dataclasses
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import uuid
from pathlib import Path

import httpx
import pytest

from control_plane import create_app
from control_plane.sdk import ApiError, Client
from tests.conftest import ADMIN, Dev, auth

ROOT = Path(__file__).resolve().parent.parent


def _need(ok: bool, what: str) -> None:
    """Skip without the tool, except where CI installed it on purpose (CP_REQUIRE_CLIENT_TOOLS)."""
    if not ok:
        if os.environ.get("CP_REQUIRE_CLIENT_TOOLS"):
            pytest.fail(f"{what} is required here but not installed")
        pytest.skip(f"needs {what}")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def live(settings, tmp_path):
    """The control plane on a real port, with its controller running. A real server is
    multi-threaded, so in-memory SQLite (one shared connection) is replaced by a file."""
    import uvicorn

    db = settings.database_url if settings.database_url != "sqlite://" else f"sqlite:///{tmp_path / 'live.db'}"
    app = create_app(dataclasses.replace(settings, controller_interval=0.05, database_url=db))
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(200):
        try:
            httpx.get(url + "/healthz", timeout=1)
            break
        except httpx.TransportError:
            time.sleep(0.05)
    yield url, app
    server.should_exit = True
    t.join(10)


def _signup(url):
    r = httpx.post(url + "/v1/signup", json={"email": f"{uuid.uuid4().hex[:8]}@example.com", "name": "D"},
                   headers={"Idempotency-Key": uuid.uuid4().hex})
    assert r.status_code == 202, r.text
    return r.json()


def _ready(url, token, tenant_id):
    for _ in range(200):
        if httpx.get(f"{url}/v1/tenants/{tenant_id}", headers=auth(token)).json().get("state") == "ready":
            return
        time.sleep(0.05)
    raise AssertionError("tenant never became ready")


# ---- SDK ------------------------------------------------------------------------------------------------

def test_sdk_creates_and_inspects_a_project_like_any_client(live):
    url, app = live
    s = _signup(url)
    _ready(url, s["token"], s["tenant"]["id"])
    with Client(url, s["token"]) as cp:
        proj = cp.projects.create(workspace_id=s["workspace"]["id"], name="from-sdk", template="web-app", wait=True)
        assert proj["state"] == "ready" and proj["template"]["name"] == "web-app"
        assert {r["service"] for r in cp.resources.list(proj["id"], kind="service")} >= {"mercury", "auth"}
        env = cp.environments.create(proj["id"], "development", from_environment="production", wait=True)
        assert {e["name"] for e in cp.environments.list(proj["id"])} == {"production", "development"}
        with pytest.raises(ApiError) as e:
            cp.projects.create(workspace_id=s["workspace"]["id"], name="Bad Name")
        assert e.value.code == "invalid_request" and e.value.next_step
        op = cp.operations.get(env["operation"]["id"])
        assert op["client"] == "sdk"


# ---- versions -------------------------------------------------------------------------------------------

def test_a_client_pinned_to_the_previous_revision_keeps_working_unchanged(client, dev, run):
    """API-01 acceptance: a client pinned to the previous version keeps working unchanged."""
    pid, _ = dev.create_project(run=run)
    meta = client.get("/v1/meta").json()["versions"]
    assert meta["current"] == "2026-11-01" and meta["header"] == "CP-API-Version"
    old = {**dev.h, "CP-API-Version": "2026-01-01"}
    current = client.get(f"/v1/projects/{pid}", headers=dev.h)
    pinned = client.get(f"/v1/projects/{pid}", headers=old)
    assert "template" in current.json() and "template" not in pinned.json()
    assert pinned.headers["cp-api-version"] == "2026-01-01" and current.headers["cp-api-version"] == "2026-11-01"
    assert {k: v for k, v in current.json().items() if k != "template"} == pinned.json()
    res = client.get(f"/v1/projects/{pid}/resources", headers=old).json()["items"]
    assert res and all("environment_id" not in r for r in res)
    # Changes through a pinned client work and answer in its shape.
    r = client.post("/v1/projects", headers={**old, "Idempotency-Key": uuid.uuid4().hex},
                    json={"workspace_id": dev.workspace_id, "name": "pinned"})
    assert r.status_code == 202 and "template" not in r.json()["project"]
    assert client.get("/v1/meta", headers={"CP-API-Version": "1999-01-01"}).status_code == 422


# ---- private endpoint -----------------------------------------------------------------------------------

def test_public_and_private_endpoints_enforce_the_same_scope(settings):
    """API-01 acceptance: create and inspect a project through the private endpoint; decisions,
    states and audit fields match the public endpoint's."""
    from fastapi.testclient import TestClient

    app = create_app(dataclasses.replace(settings, private_networks=("10.0.0.0/8",)))
    with TestClient(app) as public, TestClient(app, client=("10.1.2.3", 40000)) as private:
        r = public.post("/v1/signup", json={"email": "p@example.com", "name": "P"},
                        headers={"Idempotency-Key": uuid.uuid4().hex})
        dev = Dev(public, r.json())
        app.state.controller.run_until_idle(200)
        ids = {}
        for name, c in (("pub", public), ("priv", private)):
            r = c.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": name},
                       headers={**dev.h, "Idempotency-Key": uuid.uuid4().hex})
            assert r.status_code == 202
            ids[name] = r.json()["project"]["id"]
        app.state.controller.run_until_idle(200)
        a = public.get(f"/v1/projects/{ids['pub']}", headers=dev.h).json()
        b = private.get(f"/v1/projects/{ids['priv']}", headers=dev.h).json()
        same = ("state", "plan", "region", "isolation", "tenant_id", "workspace_id")
        assert {k: a[k] for k in same} == {k: b[k] for k in same}
        # The same refusal, with the same reason, either way.
        other = public.post("/v1/signup", json={"email": "q@example.com", "name": "Q"},
                            headers={"Idempotency-Key": uuid.uuid4().hex}).json()
        for c in (public, private):
            r = c.get(f"/v1/projects/{ids['pub']}", headers=auth(other["token"]))
            assert r.status_code == 404 and r.json()["error"]["message"] == "not found"
        audit = {e["project_id"]: e for e in public.get(f"/v1/tenants/{dev.tenant_id}/audit", headers=dev.h,
                                                        params={"action": "project.create"}).json()["items"]}
        assert audit[ids["priv"]]["details"].get("endpoint") == "private"
        assert {k for k in audit[ids["pub"]]} == {k for k in audit[ids["priv"]]}
        assert audit[ids["pub"]]["decision"] == audit[ids["priv"]]["decision"] == "allow"
        # A tenant can require the private endpoint.
        assert public.patch(f"/v1/tenants/{dev.tenant_id}", json={"management_access": "private_only"},
                            headers=dev.h).status_code == 200
        r = public.get(f"/v1/projects/{ids['priv']}", headers=dev.h)
        assert r.status_code == 403 and "private endpoint" in r.json()["error"]["message"]
        assert private.get(f"/v1/projects/{ids['priv']}", headers=dev.h).status_code == 200


# ---- console --------------------------------------------------------------------------------------------

def test_console_creates_and_inspects_a_project_through_the_api(live):
    """The console is a client of the same API: a project it creates is an ordinary operation."""
    _need(bool(shutil.which("node")) and subprocess.run(["node", "-e", "require('playwright')"],
                                                         capture_output=True).returncode == 0, "node and playwright")
    url, app = live
    s = _signup(url)
    _ready(url, s["token"], s["tenant"]["id"])
    r = subprocess.run(["node", str(ROOT / "tests" / "console_e2e.js"), url, s["token"], ADMIN], capture_output=True,
                       text=True, timeout=120)
    assert r.returncode == 0 and "CONSOLE-OK" in r.stdout, r.stdout + r.stderr[:1500]
    h = auth(s["token"])
    proj = next(x for x in httpx.get(url + "/v1/projects", headers=h).json()["items"] if x["name"] == "from-console")
    ops = httpx.get(f"{url}/v1/projects/{proj['id']}/operations", headers=h).json()["items"]
    assert any(o["type"] == "project.create" and o["client"] == "console" for o in ops)


# ---- Terraform ------------------------------------------------------------------------------------------

def test_terraform_provider_applies_plans_cleanly_and_destroys(live, tmp_path):
    """The Terraform provider (terraform-provider-cp) is a client of the same API ("iac")."""
    _need(bool(shutil.which("go")) and bool(os.environ.get("CP_TEST_TERRAFORM") or shutil.which("terraform")),
          "go and terraform")
    tf = os.environ.get("CP_TEST_TERRAFORM") or shutil.which("terraform")
    url, app = live
    s = _signup(url)
    _ready(url, s["token"], s["tenant"]["id"])
    bin_dir = tmp_path / "bin"
    subprocess.run(["go", "build", "-o", str(bin_dir / "terraform-provider-cp"), "."], cwd=ROOT / "terraform-provider-cp",
                   check=True)
    rc = tmp_path / "terraformrc"
    rc.write_text('provider_installation {\n  dev_overrides { "registry.terraform.io/personalash/cp" = "%s" }\n'
                  '  direct {}\n}\n' % bin_dir)
    work = tmp_path / "work"
    work.mkdir()
    (work / "main.tf").write_text('''
terraform {
  required_providers {
    cp = { source = "registry.terraform.io/personalash/cp" }
  }
}
provider "cp" {}
data "cp_workspace" "default" {}
resource "cp_project" "app" {
  workspace_id = data.cp_workspace.default.id
  name         = "tf-app"
  template     = "web-app"
}
resource "cp_environment" "dev" {
  project_id       = cp_project.app.id
  name             = "development"
  from_environment = "production"
}
resource "cp_service" "analytics" {
  project_id = cp_project.app.id
  service    = "analytics"
}
output "project_id" { value = cp_project.app.id }
output "dev_endpoint" { value = cp_environment.dev.endpoint }
''')
    env = {**os.environ, "TF_CLI_CONFIG_FILE": str(rc), "CP_URL": url, "CP_TOKEN": s["token"],
           "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}

    def tfrun(*args, ok=(0,)):
        r = subprocess.run([tf, *args, "-no-color"], cwd=work, env=env, capture_output=True, text=True, timeout=300)
        assert r.returncode in ok, r.stdout + r.stderr
        return r

    tfrun("apply", "-auto-approve")
    out = json.loads(tfrun("output", "-json").stdout)
    pid = out["project_id"]["value"]
    h = auth(s["token"])
    proj = httpx.get(f"{url}/v1/projects/{pid}", headers=h).json()
    assert proj["state"] == "ready" and proj["template"]["name"] == "web-app"
    assert out["dev_endpoint"]["value"]
    services = {r["service"] for r in httpx.get(f"{url}/v1/projects/{pid}/resources", headers=h,
                                                params={"kind": "service"}).json()["items"]}
    assert {"mercury", "auth", "storage", "analytics"} <= services
    ops = httpx.get(f"{url}/v1/projects/{pid}/operations", headers=h).json()["items"]
    assert {o["client"] for o in ops if o["type"] in ("project.create", "environment.create")} == {"iac"}
    assert tfrun("plan", "-detailed-exitcode").returncode == 0  # nothing drifts
    tfrun("destroy", "-auto-approve")
    assert httpx.get(f"{url}/v1/projects/{pid}", headers=h).status_code == 404
