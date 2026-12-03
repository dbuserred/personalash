"""Mercury against real Postgres (skipped without CP_TEST_MERCURY_URL): PRJ-03, PRJ-04, SUB-05,
DAT-03, CX-04, TEN-06."""
import pytest

psycopg = pytest.importorskip("psycopg")


@pytest.fixture(autouse=True)
def _need_postgres(platform):
    if not platform.registry.get("mercury").real:
        pytest.skip("needs the Postgres backend (set CP_TEST_MERCURY_URL)")


def _uri(client, dev, pid, ep_id):
    return client.post(f"/v1/projects/{pid}/resources/{ep_id}/credentials:reveal", headers=dev.h).json()["connection_uri"]


def _endpoint(client, dev, pid, branch_id, name, mode="read_write", run=None):
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "endpoint", "name": name, "parent_id": branch_id,
        "spec": {"mode": mode, "max_cu": 1}})
    assert r.status_code == 202, r.text
    run()
    return r.json()["resource"]["id"]


def test_query_ready_and_branch_copy(client, dev, run):
    """PRJ-01, PRJ-04, CX-04: Ready means query-ready; a branch starts as a copy and then diverges."""
    pid, _ = dev.create_project(run=run)
    main_ep = dev.one(pid, "endpoint")
    with psycopg.connect(_uri(client, dev, pid, main_ep["id"])) as c:
        c.execute("CREATE TABLE items (id int primary key, name text)")
        c.execute("INSERT INTO items VALUES (1, 'on main')")
    db_ = dev.one(pid, "database")
    main = dev.one(pid, "branch", "main")
    br = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "branch", "name": "dev", "parent_id": db_["id"],
        "spec": {"from_branch": main["id"], "ttl_s": 3600}}).json()["resource"]
    run()
    ep = _endpoint(client, dev, pid, br["id"], "dev-rw", run=run)
    with psycopg.connect(_uri(client, dev, pid, ep)) as c:
        assert c.execute("SELECT name FROM items").fetchall() == [("on main",)]
        c.execute("INSERT INTO items VALUES (2, 'on dev')")  # objects owned by the database owner role
    with psycopg.connect(_uri(client, dev, pid, main_ep["id"])) as c:
        assert c.execute("SELECT count(*) FROM items").fetchone() == (1,)


def test_read_only_endpoint_is_enforced_by_postgres(client, dev, run):
    """PRJ-03: read-write and read-only endpoints on one branch serve independently."""
    pid, _ = dev.create_project(run=run)
    rw = dev.one(pid, "endpoint")["id"]
    with psycopg.connect(_uri(client, dev, pid, rw)) as c:
        c.execute("CREATE TABLE t (x int)")
        c.execute("INSERT INTO t VALUES (1)")
    ro = _endpoint(client, dev, pid, dev.one(pid, "branch")["id"], "ro", mode="read_only", run=run)
    with psycopg.connect(_uri(client, dev, pid, ro)) as c:
        assert c.execute("SELECT x FROM t").fetchall() == [(1,)]
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            c.execute("INSERT INTO t VALUES (2)")


def test_one_tenant_cannot_reach_another_tenants_database(client, signup, run):
    """SUB-05, TEN-01: credentials scoped to one tenant cannot reach another tenant's data."""
    a, b = signup(), signup()
    pa, _ = a.create_project(run=run)
    pb, _ = b.create_project(run=run)
    ua = _uri(client, a, pa, a.one(pa, "endpoint")["id"])
    ub = _uri(client, b, pb, b.one(pb, "endpoint")["id"])
    db_a = ua.rsplit("/", 1)[1]
    with pytest.raises(psycopg.OperationalError) as e:
        psycopg.connect(ub.rsplit("/", 1)[0] + "/" + db_a)
    assert "permission denied" in str(e.value)


def test_suspend_cuts_sessions_and_logins_resume_restores(client, dev, run):
    """SUB-03: suspending releases compute (no logins, sessions ended); resume restores the same endpoint."""
    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")["id"]
    uri = _uri(client, dev, pid, ep)
    live = psycopg.connect(uri)
    client.post(f"/v1/projects/{pid}/resources/{ep}:suspend", headers=dev.h)
    run()
    with pytest.raises(psycopg.OperationalError):
        live.execute("SELECT 1")
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(uri)
    client.post(f"/v1/projects/{pid}/resources/{ep}:resume", headers=dev.h)
    run()
    with psycopg.connect(uri) as c:
        assert c.execute("SELECT 1").fetchone() == (1,)


def test_removing_an_endpoint_keeps_the_data(client, dev, run):
    """PRJ-03: removing an endpoint never removes the durable state behind it."""
    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")["id"]
    with psycopg.connect(_uri(client, dev, pid, ep)) as c:
        c.execute("CREATE TABLE keep (v text)")
        c.execute("INSERT INTO keep VALUES ('still here')")
    client.delete(f"/v1/projects/{pid}/resources/{ep}", headers=dev.h)
    run()
    new = _endpoint(client, dev, pid, dev.one(pid, "branch")["id"], "again", run=run)
    with psycopg.connect(_uri(client, dev, pid, new)) as c:
        assert c.execute("SELECT v FROM keep").fetchone() == ("still here",)


def test_backup_restore_marker_row(client, dev, run):
    """DAT-03 (and the marker idea from DAT-02): restore a backup into a new branch; rows written after
    the backup are absent there and still present on the source."""
    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")["id"]
    br = dev.one(pid, "branch")
    with psycopg.connect(_uri(client, dev, pid, ep)) as c:
        c.execute("CREATE TABLE marks (m text)")
        c.execute("INSERT INTO marks VALUES ('before')")
    b = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=dev.h).json()["backup"]
    run()
    with psycopg.connect(_uri(client, dev, pid, ep)) as c:
        c.execute("INSERT INTO marks VALUES ('after')")
    client.post(f"/v1/projects/{pid}/backups/{b['id']}:restore", json={"name": "at-backup"}, headers=dev.h)
    run()
    restored = dev.one(pid, "branch", "at-backup")
    rep = _endpoint(client, dev, pid, restored["id"], "at-backup-rw", run=run)
    with psycopg.connect(_uri(client, dev, pid, rep)) as c:
        assert c.execute("SELECT m FROM marks ORDER BY m").fetchall() == [("before",)]
        c.execute("INSERT INTO marks VALUES ('writable')")  # restored objects belong to the owner role
    with psycopg.connect(_uri(client, dev, pid, ep)) as c:
        assert c.execute("SELECT count(*) FROM marks").fetchone() == (2,)



def test_customers_get_the_public_address_while_the_platform_uses_its_own(settings):
    """A container or load balancer in front of Postgres: customers are told the published address
    (CP_MERCURY_PUBLIC_ADDRESS); provisioning, backups and the platform's own queries keep using the
    admin URL's host."""
    import dataclasses
    import uuid
    from urllib.parse import urlsplit

    from fastapi.testclient import TestClient

    from control_plane import create_app

    app = create_app(dataclasses.replace(settings, mercury_public_address="db.customers.example:6543"))
    with TestClient(app) as client:
        s = client.post("/v1/signup", json={"email": f"{uuid.uuid4().hex[:8]}@example.com", "name": "P"}).json()
        h = {"Authorization": f"Bearer {s['token']}"}
        app.state.controller.run_once()
        r = client.post("/v1/projects", json={"workspace_id": s["workspace"]["id"], "name": "pub"},
                        headers={**h, "Idempotency-Key": uuid.uuid4().hex})
        assert r.status_code == 202, r.text
        pid = r.json()["project"]["id"]
        for _ in range(5):
            app.state.controller.run_once()
        ep = next(x for x in client.get(f"/v1/projects/{pid}/resources", headers=h).json()["items"]
                  if x["kind"] == "endpoint")
        assert ep["state"] == "ready" and ep["outputs"]["connect"]["host"] == "db.customers.example"
        uri = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=h).json()["connection_uri"]
        u = urlsplit(uri)
        assert (u.hostname, u.port) == ("db.customers.example", 6543)
        # The same credentials work at the server's real address (what the published port forwards to).
        backend = app.state.platform.registry.get("mercury").backend
        with psycopg.connect(host=backend.host, port=backend.port, dbname=u.path.lstrip("/"), user=u.username,
                             password=u.password) as c:
            assert c.execute("SELECT 1").fetchone() == (1,)


def test_a_role_with_grants_copied_into_a_branch_database_still_drops(platform):
    """A branch's database is a copy of its parent's (CREATE DATABASE ... TEMPLATE), grants included,
    so an endpoint's role can hold privileges in a database that isn't its own. drop_role cleared
    only its own, and DROP ROLE then failed ("some objects depend on it", 1 object in the branch's
    database) whenever the parent's endpoint went before the branch: test_strata_github's preview
    branches, now and then."""
    b = platform.registry.get("mercury").backend
    role, parent, child = "zz_drop_role_e", "zz_drop_role_parent", "zz_drop_role_child"
    for d in (child, parent):
        b._run(f'DROP DATABASE IF EXISTS "{d}" WITH (FORCE)')
    b._run(f'DROP ROLE IF EXISTS "{role}"')
    try:
        b._run(f'CREATE ROLE "{role}" LOGIN')
        b._run(f'CREATE DATABASE "{parent}"')
        b._run(f'GRANT CONNECT ON DATABASE "{parent}" TO "{role}"')
        b._run(f'CREATE TABLE public.t (x int); GRANT SELECT ON public.t TO "{role}"; '
               f'ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO "{role}"', dbname=parent)
        b._run(f'CREATE DATABASE "{child}" TEMPLATE "{parent}"')
        b._run(f'GRANT CONNECT ON DATABASE "{child}" TO "{role}"')
        b.drop_role(role, parent)
        assert not b._run("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (role,), fetch=True)
    finally:
        for d in (child, parent):
            b._run(f'DROP DATABASE IF EXISTS "{d}" WITH (FORCE)')
        b._run(f'DROP ROLE IF EXISTS "{role}"')
