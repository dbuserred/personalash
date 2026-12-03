"""A project's direct Postgres connection (control_plane/strata/pipelines/endpoint.py, pooler.py):
the login roles and their grants on a real Postgres, the pooler's auth_query and allow-list, the
Connect dialog's API, and the TM-PGEP-* rows of docs/threat-model.md.

The engine runs in "direct" mode here (no PgBouncer): the roles, grants and password handling are
the same as behind the pooler, and the pooler's rules are checked as rendered (and as PgBouncer's
hba format and CloudNativePG's Pooler expect them)."""
import dataclasses
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from control_plane.models import AuditEvent, LogEntry, Resource, StrataPgEndpoint
from control_plane.strata.pipelines import endpoint as E
from control_plane.strata.pipelines import pooler as PO
from control_plane.strata.teradata.cloud import limits as td_limits
from tests.conftest import MERCURY_URL
from tests.test_strata import account, org, run
from tests.test_strata_terminal import member

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")


@pytest.fixture(autouse=True)
def _limits():
    td_limits.hits.clear()
    yield
    td_limits.hits.clear()


@pytest.fixture
def eapp(settings):
    return create_app(dataclasses.replace(settings, strata_show_links=True, pg_endpoint_mode="direct"))


@pytest.fixture
def ec(eapp):
    with TestClient(eapp) as c:
        yield c


def project(c, app, h, t, name):
    r = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": name}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"]
    run(app)
    return pid


@pytest.fixture
def world(ec, eapp):
    s = account(ec)
    o, t, h = org(ec, s)
    run(eapp, 5)
    pid = project(ec, eapp, h, t, "shop")
    return {"s": s, "o": o, "t": t, "h": h, "pid": pid}


def path(pid, rest=""):
    return f"/strata/v1/projects/{pid}/pg-endpoint{rest}"


def enable(c, w):
    r = c.post(path(w["pid"], ":enable"), headers=w["h"])
    assert r.status_code == 200, r.text
    return r.json()


def reveal(c, w):
    r = c.post(path(w["pid"], "/password:reveal"), headers=w["h"])
    assert r.status_code == 200, r.text
    return r.json()


def conn_args(info, password, database=None):
    return {"host": info["transaction"]["host"], "port": info["transaction"]["port"],
            "dbname": database or info["database"], "user": info["user"], "password": password,
            "connect_timeout": 5}


def sql(c, w, query):
    api = c.get(f"/strata/v1/projects/{w['pid']}/api", headers=w["h"]).json()
    base = "/" + api["url"].split("://", 1)[1].split("/", 1)[1]
    r = c.post(f"{base}/pg/v1/query", json={"query": query}, headers={"apikey": api["service_role_key"]})
    assert r.status_code == 200, r.text
    return r.json()


def admin(query, params=None, dbname=None):
    from control_plane.adapters.mercury import _with_db

    url = MERCURY_URL if dbname is None else _with_db(MERCURY_URL, dbname)
    with psycopg.connect(url, autocommit=True) as conn:
        cur = conn.execute(query, params)
        return cur.fetchall() if cur.description else None


# ---- unit: validation and rendering (no engine needed) ------------------------------------------------------

@pytest.mark.parametrize("bad", ["0.0.0.0/0", "::/0", "0.0.0.0/1", "8.0.0.0/8", "10.0.0.0/24", "192.168.1.7",
                                 "127.0.0.1", "169.254.1.1", "100.64.0.1", "fd00::1", "::ffff:8.8.8.8",
                                 "224.0.0.1", "not-an-ip", "8.8.8.8/33", ""])
def test_the_allow_list_refuses_the_whole_internet_and_private_ranges(bad):
    """TM-PGEP-4: never 0.0.0.0/0, nothing wider than a /16, and only public addresses."""
    with pytest.raises(Exception):
        E.check_cidr(bad)


def test_the_allow_list_takes_public_ranges_and_known_presets_only():
    cidrs, presets = E.check_allow_list([{"cidr": "8.8.8.8", "label": "office\nx"}, {"cidr": "8.8.4.0/24"},
                                         "8.8.8.8/32"], ["fivetran:GCP_US_EAST4"])
    assert cidrs == [{"cidr": "8.8.8.8/32", "label": "officex"}, {"cidr": "8.8.4.0/24", "label": ""}]
    assert presets == ["fivetran:GCP_US_EAST4"]
    with pytest.raises(Exception):
        E.check_allow_list([], ["anything:else"])
    for p in E.preset_view():  # every preset in the data file is a valid, public range with a source
        assert p["source"].startswith("https://") and p["cidrs"]
        for c in p["cidrs"]:
            assert E.check_cidr(c) == c


def test_the_pooler_rules_are_closed_by_default_and_tls_only():
    """TM-PGEP-3/4: with no allow-list entries nothing but rejects; plaintext is refused first; a
    role is let in only to its own database from its own ranges."""
    assert PO.rules([]) == PO.HEAD + PO.TAIL
    assert PO.HEAD == ["hostnossl all all 0.0.0.0/0 reject", "hostnossl all all ::/0 reject"]
    lines = PO.rules([("b_db1", ["o_a_direct", "o_a_ft_load"], ["8.8.8.0/24"]), ("b_db2", ["o_b_direct"], ["1.1.1.1/32"]),
                      ("b_bad db", ["x"], ["1.1.1.1/32"]), ("b_db3", ["evil all"], ["1.1.1.1/32"])])
    assert lines[:2] == PO.HEAD and lines[-2:] == PO.TAIL
    body = lines[2:-2]
    assert body == ["hostssl b_db1 o_a_direct 8.8.8.0/24 scram-sha-256", "hostssl b_db1 o_a_ft_load 8.8.8.0/24 scram-sha-256",
                    "hostssl b_db2 o_b_direct 1.1.1.1/32 scram-sha-256"]
    assert not any(" all " in ln for ln in body)  # never a wildcard database or user


def test_scram_verifier_is_what_postgres_stores():
    v = E.scram_verifier("pw", salt=b"0123456789abcdef")
    assert v.startswith("SCRAM-SHA-256$4096:") and "pw" not in v.split("$", 2)[2]


def test_the_kubernetes_sink_merge_patches_both_poolers(tmp_path, settings):
    """The controller writes pg_hba into spec.pgbouncer of exactly the named Poolers, with its token."""
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_PATCH(self):
            n = int(self.headers.get("content-length") or 0)
            seen.append((self.path, self.headers.get("content-type"), self.headers.get("authorization"),
                         json.loads(self.rfile.read(n))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (tmp_path / "token").write_text("sa-token\n")
    try:
        s = dataclasses.replace(settings, pg_endpoint_mode="pooler", pg_endpoint_namespace="cp")
        sink = PO.KubernetesSink(s, base=f"http://127.0.0.1:{srv.server_port}", token_dir=str(tmp_path))
        sink.apply(PO.rules([]))
    finally:
        srv.shutdown()
    assert [p for p, *_ in seen] == ["/apis/postgresql.cnpg.io/v1/namespaces/cp/poolers/engine-pooler-tx",
                                     "/apis/postgresql.cnpg.io/v1/namespaces/cp/poolers/engine-pooler-session"]
    assert all(ct == "application/merge-patch+json" and a == "Bearer sa-token" for _, ct, a, _ in seen)
    assert seen[0][3] == {"spec": {"pgbouncer": {"pg_hba": PO.rules([])}}}


def test_off_unless_the_operator_turns_it_on(settings):
    with TestClient(create_app(dataclasses.replace(settings, strata_show_links=True))) as c:
        s = account(c)
        _, t, h = org(c, s)
        r = c.post(path("prj_00000000000000000000", ":enable"), headers=h)
        assert r.status_code in (404, 503)


# ---- on a real engine -------------------------------------------------------------------------------------

@needs_pg
def test_enable_reveal_once_connect_rotate_and_disable(ec, eapp, world):
    st = ec.get(path(world["pid"]), headers=world["h"]).json()
    assert st["available"] and not st["enabled"] and st["allow_list"] == {"cidrs": [], "presets": []}
    st = enable(ec, world)
    info = st["connection"]
    assert st["enabled"] and st["password_available"] and not st["open"]  # closed: no address listed yet
    assert info["user"].endswith("_direct") and info["database"].startswith("b_")
    assert "[YOUR-PASSWORD]" in info["transaction"]["uri"] and "sslmode=" in info["session"]["uri"]
    assert st["connection_limit"] == E.CONN_LIMITS["free"]
    out = reveal(ec, world)
    pw = out["password"]
    assert len(pw) == E.PASSWORD_CHARS and pw in out["session_uri"]
    # Once: the second reveal is refused, and the secret is gone from the store.
    r = ec.post(path(world["pid"], "/password:reveal"), headers=world["h"])
    assert r.status_code == 409 and "rotate" in r.json()["error"]["next_step"].lower()
    with eapp.state.platform.sessions() as db:
        row = db.get(StrataPgEndpoint, world["pid"])
        assert row.reveal_ref is None and row.revealed_at is not None
        acts = [a.action for a in db.scalars(select(AuditEvent).where(AuditEvent.project_id == world["pid"]))]
        assert acts.count("pg_endpoint.password.reveal") == 2
        dumped = json.dumps([a.details for a in db.scalars(select(AuditEvent))], default=str) + \
            json.dumps([e.message for e in db.scalars(select(LogEntry))])
        assert pw not in dumped
    # The role: a login, not a superuser, NOINHERIT, the plan's connection limit, in the pooler group.
    (canlogin, su, inherit, repl, bypass, limit), = admin(
        "SELECT rolcanlogin, rolsuper, rolinherit, rolreplication, rolbypassrls, rolconnlimit FROM pg_roles "
        "WHERE rolname = %s", (info["user"],))
    assert canlogin and not su and not inherit and not repl and not bypass and limit == E.CONN_LIMITS["free"]
    assert admin("SELECT 1 FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid JOIN pg_roles u ON "
                 "u.oid = m.member WHERE g.rolname = %s AND u.rolname = %s", (E.POOLER_GROUP, info["user"]))
    # Stored as a SCRAM verifier (computed client-side), never the plain password.
    (stored,), = admin("SELECT rolpassword FROM pg_authid WHERE rolname = %s", (info["user"],))
    assert stored.startswith("SCRAM-SHA-256$") and pw not in stored
    # Works like the SQL editor: acting as the database's owner.
    sql(ec, world, "create table items (id bigint primary key, title text)")
    with psycopg.connect(**conn_args(info, pw)) as c:
        who = c.execute("SELECT current_user, session_user").fetchone()
        assert who[1] == info["user"] and who[0].startswith("o_") and not who[0].endswith("_direct")
        c.execute("insert into items values (1, 'a')")
        c.execute("create table made_here (x int)")
    # Rotate: the old password stops working.
    st = ec.post(path(world["pid"], ":rotate"), headers=world["h"]).json()
    assert st["password_available"]
    pw2 = reveal(ec, world)["password"]
    assert pw2 != pw
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(**conn_args(info, pw)).close()
    psycopg.connect(**conn_args(info, pw2)).close()
    # Off: the login is gone, the project's data is not.
    st = ec.post(path(world["pid"], ":disable"), headers=world["h"]).json()
    assert not st["enabled"]
    assert not admin("SELECT 1 FROM pg_roles WHERE rolname = %s", (info["user"],))
    assert sql(ec, world, "select count(*) n from made_here")["rows"] == [[0]]


@needs_pg
def test_a_projects_login_cant_reach_another_projects_database(ec, eapp, world):
    """TM-PGEP-1: CONNECT only to its own database; no role leaks between projects."""
    a = enable(ec, world)["connection"]
    pw = reveal(ec, world)["password"]
    pid_b = project(ec, eapp, world["h"], world["t"], "other")
    wb = {**world, "pid": pid_b}
    b = enable(ec, wb)["connection"]
    assert a["user"] != b["user"] and a["database"] != b["database"]
    with pytest.raises(psycopg.OperationalError) as e:
        psycopg.connect(**conn_args(a, pw, database=b["database"])).close()
    assert "permission denied" in str(e.value) or "not have CONNECT" in str(e.value)
    # Nor can it become the other project's owner, anon or authenticated role.
    with psycopg.connect(**conn_args(a, pw)) as c:
        other_owner = admin("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = %s", (b["database"],))[0][0]
        for role in (other_owner, other_owner + "_anon", other_owner + "_authenticated", b["user"], "postgres"):
            with pytest.raises(psycopg.Error):
                c.execute(f'SET ROLE "{role}"')
            c.rollback()
    # The rendered pooler rules give each login its own database only.
    with eapp.state.platform.sessions() as db:
        for row in db.scalars(select(StrataPgEndpoint)):
            row.cidrs = [{"cidr": "8.8.8.0/24", "label": ""}]
        db.commit()
        lines = PO.current_rules(db)
    assert f"hostssl {a['database']} {a['user']} 8.8.8.0/24 scram-sha-256" in lines
    assert not any(f"{b['database']} {a['user']}" in ln or f"{a['database']} {b['user']}" in ln for ln in lines)


@needs_pg
def test_the_auth_query_answers_only_for_pooler_logins(ec, eapp, world):
    """TM-PGEP-2: through the public pooler only members of cp_pooler_login can be looked up, never
    a superuser, a replication role or the project's internal endpoint login; PUBLIC can't run the
    lookup and the auth user can read nothing else."""
    info = enable(ec, world)["connection"]
    backend = eapp.state.platform.registry.get("mercury").backend
    E.ensure_platform_roles(backend, "auth-user-test-password")
    with eapp.state.platform.sessions() as db:
        ep = db.scalars(select(Resource).where(Resource.project_id == world["pid"], Resource.name == "main-rw")).one()
        internal = ep.outputs["user"]
    admin("DROP ROLE IF EXISTS cp_test_repl")
    admin("CREATE ROLE cp_test_repl LOGIN REPLICATION PASSWORD 'x' IN ROLE cp_pooler_login")
    try:
        with psycopg.connect(host=backend.host, port=backend.port, dbname="postgres", user=E.POOLER_AUTH_USER,
                             password="auth-user-test-password") as c:
            look = lambda u: c.execute("SELECT usename, passwd FROM _cp_pooler.lookup(%s)", (u,)).fetchall()  # noqa: E731
            got = look(info["user"])
            assert got and got[0][0] == info["user"] and got[0][1].startswith("SCRAM-SHA-256$")
            # Every other name gets the same unusable verifier (no password matches it), so PgBouncer
            # refuses them all the same way, at pg_hba (TM-PGEP-12): never a real one.
            for u in ("postgres", "cp_test_repl", internal, E.POOLER_AUTH_USER, "nobody"):
                assert look(u) == [(u, E.UNUSABLE_VERIFIER)], u
            with pytest.raises(psycopg.Error):
                c.execute("SELECT passwd FROM pg_shadow")
            c.rollback()
        # A tenant's own logins can't run the lookup: they can't even connect to `postgres`
        # (TM-DATAPLANE-8), and wouldn't be allowed to execute it there.
        pw = reveal(ec, world)["password"]
        with pytest.raises(psycopg.Error, match="permission denied for database"):
            psycopg.connect(**{**conn_args(info, pw), "dbname": "postgres"}).close()
        assert admin("SELECT has_function_privilege(%s, '_cp_pooler.lookup(text)', 'EXECUTE')",
                     (info["user"],)) == [(False,)]
    finally:
        admin("DROP ROLE IF EXISTS cp_test_repl")


@needs_pg
def test_only_owners_turn_it_on_and_see_the_password(ec, eapp, world):
    enable(ec, world)
    editor, _ = member(eapp, ec, world["o"]["id"], world["pid"], "editor", "ed@example.com")
    viewer, _ = member(eapp, ec, world["o"]["id"], world["pid"], "viewer", "vi@example.com")
    for who in (editor, viewer):
        for method, rest, body in (("post", ":enable", None), ("post", ":disable", None), ("post", ":rotate", None),
                                   ("post", "/password:reveal", None), ("put", "/allow-list", {"cidrs": []})):
            r = getattr(ec, method)(path(world["pid"], rest), headers=who, **({"json": body} if body else {}))
            assert r.status_code == 403, (rest, r.text)
    assert ec.get(path(world["pid"]), headers=viewer).status_code == 200
    _, _, other = org(ec, account(ec, "mallory@example.com"), "Mallory Inc")
    assert ec.get(path(world["pid"]), headers=other).status_code == 404


@needs_pg
def test_allow_list_api_and_presets_and_the_rendered_file(ec, eapp, world):
    enable(ec, world)
    r = ec.put(path(world["pid"], "/allow-list"), headers=world["h"], json={"cidrs": [{"cidr": "0.0.0.0/0"}]})
    assert r.status_code == 422
    r = ec.put(path(world["pid"], "/allow-list"), headers=world["h"],
               json={"cidrs": [{"cidr": "8.8.8.8", "label": "office"}], "presets": ["fivetran:GCP_US_EAST4"]})
    assert r.status_code == 200, r.text
    st = r.json()
    assert st["open"] and st["allow_list"]["cidrs"] == [{"cidr": "8.8.8.8/32", "label": "office"}]
    a = [x for x in ec.get(f"/strata/v1/projects/{world['pid']}/pipelines", headers=world["h"]).json()["endpoint"]["presets"]]
    assert any(p["id"] == "fivetran:GCP_US_EAST4" for p in a)
    # The controller renders the file (direct mode) with the preset's ranges too.
    run(eapp, 2)
    state = PO.State()
    PO.sync_pass(eapp.state.platform, state)
    text = (PO.FileSink(eapp.state.platform.settings).path).read_text()
    user = st["connection"]["user"]
    assert "8.8.8.8/32 scram-sha-256" in text and "35.234.176.144/29" in text and user in text
    assert text.splitlines()[0] == "hostnossl all all 0.0.0.0/0 reject"
    with eapp.state.platform.sessions() as db:
        a = [e for e in db.scalars(select(AuditEvent).where(AuditEvent.action == "pg_endpoint.allow_list"))]
        assert a and a[-1].details["cidrs"] == ["8.8.8.8/32"]


@needs_pg
def test_direct_connections_count_as_activity_and_wake_a_sleeping_project(ec, eapp, world):
    info = enable(ec, world)["connection"]
    pw = reveal(ec, world)["password"]
    platform = eapp.state.platform
    backend = platform.registry.get("mercury").backend
    with platform.sessions() as db:
        ep = db.scalars(select(Resource).where(Resource.project_id == world["pid"], Resource.name == "main-rw")).one()
        before = ep.last_activity_at
    clock.advance(5)
    with psycopg.connect(**conn_args(info, pw)):
        assert PO.sample_activity(platform, backend) == 0
        with platform.sessions() as db:
            ep = db.get(Resource, ep.id)
            assert ep.last_activity_at and (before is None or ep.last_activity_at > before)
            ep.state = "suspended"
            db.commit()
        assert PO.sample_activity(platform, backend) == 1  # a resume was submitted
    with platform.sessions() as db:
        assert db.get(Resource, ep.id).state == "resuming"


# ---- the deployment (deploy/aws/pg_endpoint.py, deploy.sh, shutdown.sh, the chart) ------------------------

def _pg_endpoint_module():
    import importlib.util
    from pathlib import Path

    p = Path(__file__).resolve().parents[1] / "deploy/aws/pg_endpoint.py"
    spec = importlib.util.spec_from_file_location("pg_endpoint_deploy", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_the_poolers_start_closed_use_strata_auth_and_require_tls():
    m = _pg_endpoint_module()
    items = m.manifests("staging", None, [])
    poolers = [i for i in items if i["kind"] == "Pooler"]
    assert {p["metadata"]["name"]: p["spec"]["pgbouncer"]["poolMode"] for p in poolers} == \
        {"engine-pooler-tx": "transaction", "engine-pooler-session": "session"}
    for p in poolers:
        pb = p["spec"]["pgbouncer"]
        assert pb["authQuery"] == "SELECT usename, passwd FROM _cp_pooler.lookup($1)"
        assert pb["authQuerySecret"] == {"name": "engine-pooler-auth"}
        # CloudNativePG refuses any parameter outside its list at admission; of those it accepts, what
        # it decides itself (client_tls_sslmode, auth_type...) is left to it: TLS is required by
        # pg_hba's leading hostnossl rejects instead.
        assert set(pb["parameters"]) <= m.CNPG_ALLOWED_PARAMETERS, set(pb["parameters"]) - m.CNPG_ALLOWED_PARAMETERS
        assert not set(pb["parameters"]) & m.CNPG_OWN_PARAMETERS
        assert pb["pg_hba"][:2] == ["hostnossl all all 0.0.0.0/0 reject", "hostnossl all all ::/0 reject"]
        assert pb["pg_hba"] == PO.HEAD + PO.TAIL  # closed: the rules the controller renders with no project
        svc = p["spec"]["serviceTemplate"]
        assert svc["spec"]["type"] == "LoadBalancer"
        ann = svc["metadata"]["annotations"]
        assert ann["service.beta.kubernetes.io/aws-load-balancer-target-group-attributes"] == "preserve_client_ip.enabled=true"
        assert ann["service.beta.kubernetes.io/aws-load-balancer-scheme"] == "internet-facing"
    # A redeploy keeps the allow-lists the controller wrote.
    kept = {"engine-pooler-tx": ["hostssl b_x o_y_direct 8.8.8.0/24 scram-sha-256"]}
    again = {p["metadata"]["name"]: p for p in m.manifests("staging", kept, []) if p["kind"] == "Pooler"}
    assert again["engine-pooler-tx"]["spec"]["pgbouncer"]["pg_hba"] == kept["engine-pooler-tx"]


def test_kind_gets_no_load_balancer_and_the_endpoint_is_opt_in():
    """kind has no load balancer: the rehearsal's poolers stay ClusterIP, and only with PG_ENDPOINT=1."""
    from pathlib import Path

    m = _pg_endpoint_module()
    for p in m.manifests("rehearsal", None, []):
        assert "serviceTemplate" not in p.get("spec", {}) and "LoadBalancer" not in json.dumps(p)
    root = Path(__file__).resolve().parents[1]
    sh = (root / "deploy/aws/deploy.sh").read_text()
    assert 'if [ "$1" = rehearsal ]; then [ "${PG_ENDPOINT:-0}" = 1 ]' in sh
    assert "--from-literal" not in sh and 'pg_endpoint "$mode"' in sh
    down = (root / "deploy/aws/shutdown.sh").read_text()
    assert down.count("kubectl delete pooler.postgresql.cnpg.io") == 2  # pause and destroy: their NLBs go
    rbac = (root / "deploy/helm/control-plane/templates/rbac-pg-endpoint.yaml").read_text()
    assert 'verbs: ["get", "patch"]' in rbac and "resourceNames" in rbac and 'resources: ["poolers"]' in rbac


@needs_pg
def test_the_auth_query_runs_in_the_project_database_and_a_planted_schema_is_moved_aside():
    """CloudNativePG before 1.28 set no auth_dbname (and refuses it as a parameter), so PgBouncer ran its
    auth_query in the database the client asked for: without the lookup and the auth user's CONNECT
    there, no project login could sign in through a pooler ("permission denied for database", the
    rehearsal's first run with the poolers on). 1.28+ runs it in `postgres`; the per-database lookup
    stays, so Poolers still on an older operator's configuration (mid-upgrade) sign in too. The
    tenant owns that database, so a `_cp_pooler` it made first, with a function answering for any
    name, is moved aside: the pooler only ever calls the platform's."""
    import psycopg
    from psycopg import sql

    from control_plane.adapters.mercury import RealPostgres

    b = RealPostgres(MERCURY_URL)
    db, owner = "zz_pgep_lookup", "zz_pgep_lookup_owner"
    direct = E.role_names(owner)["direct"]
    b._run(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)")
    for r in (direct, owner):
        b._run(f"DROP ROLE IF EXISTS {r}")
    try:
        E.ensure_platform_roles(b, auth_password="auth-" + "x" * 24)
        b._run(f"CREATE ROLE {owner} NOLOGIN")
        b._run(f"CREATE DATABASE {db} OWNER {owner}")
        b._run(f"REVOKE CONNECT, TEMPORARY ON DATABASE {db} FROM PUBLIC")
        # The tenant (the database's owner) plants its own lookup first: any name, a hash it chose.
        b._run(f"SET ROLE {owner}; CREATE SCHEMA _cp_pooler; "
               "CREATE FUNCTION _cp_pooler.lookup(uname text) RETURNS TABLE (usename name, passwd text) "
               "LANGUAGE sql AS $$ SELECT uname::name, 'SCRAM-SHA-256$planted'::text $$; RESET ROLE", dbname=db)
        E.ensure_direct(b, db, owner, "pw-" + "y" * 24, 5)
        rows = b._run("SELECT n.nspname, r.rolsuper FROM pg_catalog.pg_namespace n "
                      "JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner WHERE n.nspname LIKE '\\_cp\\_pooler%%' "
                      "ORDER BY 1", dbname=db, fetch=True)
        assert [tuple(r) for r in rows][0] == ("_cp_pooler", True)          # the platform's, the superuser's
        assert any(r[0].startswith("_cp_pooler_moved_") and not r[1] for r in rows)  # the tenant's, kept aside
        # As the auth user, in the project's database: it can connect and look up the project's login,
        # but not the superuser, and nothing else is open to it.
        from control_plane.adapters.mercury import _with_db

        with psycopg.connect(_with_db(MERCURY_URL, db), autocommit=True) as conn:
            conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(E.POOLER_AUTH_USER)))
            got = conn.execute("SELECT usename FROM _cp_pooler.lookup(%s)", (direct,)).fetchall()
            assert [r[0] for r in got] == [direct]
            assert conn.execute("SELECT passwd FROM _cp_pooler.lookup('postgres')").fetchall() == \
                [(E.UNUSABLE_VERIFIER,)]  # the superuser: nothing usable
            with pytest.raises(psycopg.Error):
                conn.execute("CREATE TABLE public.zz_by_auth (x int)")
        assert b._run("SELECT pg_catalog.has_database_privilege(%s, %s, 'CONNECT')", (E.POOLER_AUTH_USER, db),
                      fetch=True)[0][0] is True
        assert b._run("SELECT pg_catalog.has_database_privilege(%s, %s, 'CREATE')", (E.POOLER_AUTH_USER, db),
                      fetch=True)[0][0] is False
    finally:
        b._run(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)")
        for r in (direct, owner):
            b._run(f"DROP ROLE IF EXISTS {r}")
