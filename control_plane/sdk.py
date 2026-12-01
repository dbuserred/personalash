"""Python SDK for the management API (API-01). A thin client of the same published API the CLI,
console, Terraform provider and MCP server use: nothing here reaches a service any other way.

    from control_plane.sdk import Client

    cp = Client("https://cp.example", token="cpk_...")
    project = cp.projects.create(workspace_id=ws, name="app", wait=True)
    for r in cp.resources.list(project["id"], kind="endpoint"):
        print(r["outputs"]["host"])

Every change is sent with an idempotency key, so the SDK can retry throttling (429), standby or
impairment (503) and lost connections safely; a retry returns the original operation.
"""
from __future__ import annotations

import time
import uuid
from typing import Any

import httpx

DEFAULT_RETRIES = 5


class ApiError(Exception):
    """A refusal: code, scope, reason and next step, as the API returns them (CX-02)."""

    def __init__(self, status: int, body: dict):
        err = body.get("error", {}) if isinstance(body, dict) else {}
        self.status, self.code = status, err.get("code", "error")
        self.scope, self.next_step, self.details = err.get("scope"), err.get("next_step"), err.get("details", {})
        self.request_id = err.get("request_id")
        super().__init__(f"{status} {self.code}: {err.get('message', body)}"
                         + (f" (next step: {self.next_step})" if self.next_step else ""))


class Client:
    def __init__(self, url: str, token: str | None = None, *, api_version: str | None = None,
                 retries: int = DEFAULT_RETRIES, timeout: float = 30.0, transport: httpx.BaseTransport | None = None,
                 client_name: str = "sdk"):
        headers = {"X-Client": client_name, "User-Agent": "control-plane-sdk/1"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if api_version:
            headers["CP-API-Version"] = api_version  # pin a revision: responses keep its shape
        self.http = httpx.Client(base_url=url.rstrip("/"), headers=headers, timeout=timeout, transport=transport)
        self.retries = retries
        self.projects = _Projects(self)
        self.resources = _Resources(self)
        self.services = _Services(self)
        self.environments = _Environments(self)
        self.operations = _Operations(self)

    def close(self) -> None:
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def request(self, method: str, path: str, *, json: Any = None, params: dict | None = None,
                idempotency_key: str | None = None) -> Any:
        headers = {}
        if method not in ("GET", "HEAD"):
            headers["Idempotency-Key"] = idempotency_key or uuid.uuid4().hex
        for attempt in range(self.retries + 1):
            try:
                r = self.http.request(method, path, json=json, params=params, headers=headers)
            except httpx.TransportError:
                if attempt == self.retries:
                    raise
                time.sleep(min(2 ** attempt * 0.2, 5))
                continue
            if r.status_code in (429, 503) and attempt < self.retries:
                time.sleep(min(float(r.headers.get("Retry-After", 2 ** attempt * 0.2)), 30))
                continue
            if r.status_code >= 400:
                raise ApiError(r.status_code, r.json() if r.content else {})
            return r.json() if r.content else None
        raise RuntimeError("unreachable")

    def get(self, path: str, **params) -> Any:
        return self.request("GET", path, params={k: v for k, v in params.items() if v is not None})

    def whoami(self) -> dict:
        return self.get("/v1/whoami")

    def meta(self) -> dict:
        return self.get("/v1/meta")

    def signup(self, email: str, name: str, region: str | None = None) -> dict:
        return self.request("POST", "/v1/signup", json={"email": email, "name": name, "region": region})


class _Area:
    def __init__(self, c: Client):
        self.c = c


class _Operations(_Area):
    def get(self, op_id: str) -> dict:
        return self.c.get(f"/v1/operations/{op_id}")

    def events(self, op_id: str) -> list[dict]:
        """The operation's step-by-step timeline."""
        return self.c.get(f"/v1/operations/{op_id}/events")["events"]

    def retry(self, op_id: str) -> dict:
        """Retry a failed operation under the same ID, from the step that failed."""
        return self.c.request("POST", f"/v1/operations/{op_id}:retry")

    def wait(self, op_id: str, timeout: float = 600, poll: float = 0.5) -> dict:
        """Wait for an operation to finish; raise ApiError-like OperationFailed if it fails."""
        deadline = time.monotonic() + timeout
        while True:
            op = self.get(op_id)
            if op["state"] in ("succeeded", "failed", "cancelled"):
                if op["state"] != "succeeded":
                    raise OperationFailed(op)
                return op
            if time.monotonic() > deadline:
                raise TimeoutError(f"operation {op_id} still {op['state']} after {timeout}s")
            time.sleep(poll)


class OperationFailed(Exception):
    def __init__(self, op: dict):
        self.operation = op
        f = op.get("failure") or {}
        super().__init__(f"operation {op['id']} {op['state']}: {f.get('class')}: {f.get('reason')}"
                         + (f" (next step: {f.get('next_step')})" if f.get("next_step") else ""))


class _Projects(_Area):
    def list(self, workspace_id: str | None = None) -> list[dict]:
        """Every project you can see (the API returns them a page at a time; this follows the pages)."""
        out, cursor = [], None
        while True:
            page = self.c.get("/v1/projects", workspace_id=workspace_id, limit=500, cursor=cursor)
            out += page["items"]
            cursor = page.get("next_cursor")
            if not cursor:
                return out

    def get(self, project_id: str) -> dict:
        return self.c.get(f"/v1/projects/{project_id}")

    def create(self, *, workspace_id: str, name: str, region: str | None = None, template: str | None = None,
               wait: bool = False, idempotency_key: str | None = None, **extra) -> dict:
        body = {"workspace_id": workspace_id, "name": name, **({"region": region} if region else {}),
                **({"template": template} if template else {}), **extra}
        out = self.c.request("POST", "/v1/projects", json=body, idempotency_key=idempotency_key)
        if wait:
            self.c.operations.wait(out["operation"]["id"])
            return self.get(out["project"]["id"])
        return out

    def delete(self, project_id: str, wait: bool = False) -> dict:
        out = self.c.request("DELETE", f"/v1/projects/{project_id}")
        if wait:
            self.c.operations.wait(out["operation"]["id"])
        return out


class _Services(_Area):
    def list(self, project_id: str) -> dict:
        return self.c.get(f"/v1/projects/{project_id}/services")

    def enable(self, project_id: str, service: str, wait: bool = False) -> dict:
        out = self.c.request("POST", f"/v1/projects/{project_id}/services", json={"service": service})
        if wait:
            self.c.operations.wait(out["operation"]["id"])
        return out


class _Resources(_Area):
    def list(self, project_id: str, **filters) -> list[dict]:
        return self.c.get(f"/v1/projects/{project_id}/resources", **filters)["items"]

    def get(self, project_id: str, resource_id: str) -> dict:
        return self.c.get(f"/v1/projects/{project_id}/resources/{resource_id}")

    def create(self, project_id: str, *, service: str, kind: str, name: str, parent_id: str | None = None,
               spec: dict | None = None, wait: bool = False) -> dict:
        out = self.c.request("POST", f"/v1/projects/{project_id}/resources", json={
            "service": service, "kind": kind, "name": name, "parent_id": parent_id, "spec": spec or {}})
        if wait:
            self.c.operations.wait(out["operation"]["id"])
            return self.get(project_id, out["resource"]["id"])
        return out

    def credentials(self, project_id: str, resource_id: str) -> dict:
        return self.c.request("POST", f"/v1/projects/{project_id}/resources/{resource_id}/credentials:reveal")


class _Environments(_Area):
    def list(self, project_id: str) -> list[dict]:
        return self.c.get(f"/v1/projects/{project_id}/environments")["items"]

    def create(self, project_id: str, name: str, *, tier: str = "development", from_environment: str | None = None,
               limits: dict | None = None, wait: bool = False) -> dict:
        out = self.c.request("POST", f"/v1/projects/{project_id}/environments", json={
            "name": name, "tier": tier, "from_environment": from_environment, "limits": limits or {}})
        if wait:
            self.c.operations.wait(out["operation"]["id"])
        return out
