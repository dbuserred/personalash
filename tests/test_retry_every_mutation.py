"""API-02 regression: a retry of the same request with the same key returns the original operation
for every mutating endpoint, and starts no new work (CX-03)."""
import pytest
from sqlalchemy import func, select

from control_plane import clock
from control_plane.models import Operation


def _setup(client, dev, run, paid_tenant):
    corp = paid_tenant()
    pid, _ = corp.create_project("retry", run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "analytics"}, headers=corp.h)
    run()
    ids = {"pid": pid, "db": corp.one(pid, "database")["id"], "br": corp.one(pid, "branch")["id"],
           "ep": corp.one(pid, "endpoint")["id"], "ws": corp.workspace_id}
    client.post(f"/v1/projects/{pid}/resources/{ids['ep']}:suspend", headers=corp.h)  # for :resume
    ids["ep2"] = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "mercury", "kind": "endpoint", "name": "ep2", "parent_id": ids["br"],
        "spec": {"max_cu": 1}}).json()["resource"]["id"]  # running, for :suspend
    run()
    backups = client.get(f"/v1/projects/{pid}/backups", headers=corp.h).json()["items"]
    ids["bk"] = backups[0]["id"]
    ds = client.post(f"/v1/workspaces/{corp.workspace_id}/resources", headers=corp.h,
                     json={"kind": "dataset", "name": "d", "content": "x"}).json()
    run()
    ids["ds"] = ds["resource"]["id"]
    client.post(f"/v1/projects/{pid}/environments", json={"name": "staging"}, headers=corp.h)
    run()
    return corp, ids


CASES = [
    ("POST", "/v1/projects", lambda i: {"workspace_id": i["ws"], "name": "again"}),
    ("POST", "/v1/projects/{pid}/services", lambda i: {"service": "auth"}),
    ("POST", "/v1/projects/{pid}/resources",
     lambda i: {"service": "mercury", "kind": "branch", "name": "b2", "parent_id": i["db"]}),
    ("PATCH", "/v1/projects/{pid}/resources/{ep}", lambda i: {"spec": {"max_cu": 2}}),
    ("POST", "/v1/projects/{pid}/resources/{ep}:resume", None),
    ("POST", "/v1/projects/{pid}/resources/{ep2}:suspend", None),
    ("POST", "/v1/projects/{pid}/resources/{ep}:rotate-credentials", None),
    ("POST", "/v1/projects/{pid}/backups", lambda i: {"resource_id": i["br"]}),
    ("POST", "/v1/projects/{pid}/backups/{bk}:restore", lambda i: {"name": "restored"}),
    ("POST", "/v1/projects/{pid}:suspend", None),
    ("POST", "/v1/projects/{pid}:resume", None),
    ("POST", "/v1/workspaces/{ws}/resources", lambda i: {"kind": "notebook", "name": "nb", "content": "1"}),
    ("DELETE", "/v1/workspaces/{ws}/resources/{ds}", None),
    ("POST", "/v1/projects/{pid}/environments", lambda i: {"name": "preview-1", "tier": "preview"}),
    ("DELETE", "/v1/projects/{pid}/environments/staging", None),
    ("POST", "/v1/projects/{pid}/resources/{br}:restore-to-point",
     lambda i: {"at": clock.now().isoformat(), "name": "pitr"}),
    ("DELETE", "/v1/projects/{pid}/resources/{br}", None),
    ("DELETE", "/v1/projects/{pid}", None),
]


@pytest.mark.parametrize("method,path,body", CASES, ids=[f"{m} {p}" for m, p, _ in CASES])
def test_same_key_same_request_replays(client, dev, run, paid_tenant, platform, method, path, body):
    corp, ids = _setup(client, dev, run, paid_tenant)
    url = path.format(**ids)
    payload = body(ids) if body else None
    h = corp.headers(key=f"retry-{method}-{path}")
    first = client.request(method, url, json=payload, headers=h)
    assert first.status_code == 202, first.text
    with platform.sessions() as db:
        n = db.scalar(select(func.count()).select_from(Operation))
    again = client.request(method, url, json=payload, headers=corp.headers("cli", key=f"retry-{method}-{path}"))
    assert again.status_code == 200, again.text
    assert again.json()["replayed"] is True and again.json()["operation"]["id"] == first.json()["operation"]["id"]
    assert "no new work started" in again.json()["message"]
    with platform.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Operation)) == n  # nothing new started
