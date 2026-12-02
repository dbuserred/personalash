"""Strata, the developer product built on the control plane: sign up with a confirmation link,
create an organization (a tenant) and a project, then use the project's real Postgres through
its REST API, end-user auth, storage and SQL, with row-level security deciding who sees what."""
import dataclasses

import pytest
from fastapi.testclient import TestClient

from control_plane import clock, create_app
from tests.conftest import MERCURY_URL

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")


@pytest.fixture
def sapp(settings):
    return create_app(dataclasses.replace(settings, strata_show_links=True))


@pytest.fixture
def sc(sapp):
    with TestClient(sapp) as c:
        yield c


def run(app, rounds=40):
    for _ in range(rounds):
        app.state.controller.run_until_idle(200)
        clock.advance(2)


def account(c, email="dev@example.com", password="correct horse"):
    r = c.post("/strata/v1/signup", json={"email": email, "password": password})
    assert r.status_code == 202, r.text
    link = r.json()["delivery"]["link"]
    assert "/dashboard/verify?token=" in link
    r = c.post("/strata/v1/verify", json={"token": link.split("token=")[1], "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['session']}"}


def org(c, s, name="Acme Labs", plan="free"):
    r = c.post("/strata/v1/orgs", json={"name": name, "plan": plan, "audience": "Personal",
                                        "building": "AI assistant or agent"}, headers=s)
    assert r.status_code == 201, r.text
    o = r.json()
    t = c.post(f"/strata/v1/orgs/{o['id']}/token", headers=s).json()
    return o, t, {"Authorization": f"Bearer {t['token']}"}


# ---- accounts and organizations (no engine needed) ----------------------------------------------------

def test_sign_up_needs_the_emailed_link_before_signing_in(sc):
    r = sc.post("/strata/v1/signup", json={"email": "New@Example.com", "password": "pw-long-enough"})
    assert r.status_code == 202 and r.json()["status"] == "check_your_email"
    link = r.json()["delivery"]["link"]
    # Not confirmed yet: signing in sends a new link instead.
    r = sc.post("/strata/v1/signin", json={"email": "new@example.com", "password": "pw-long-enough"})
    assert r.status_code == 403 and "confirm your email" in r.json()["error"]["message"]
    # The link alone isn't enough: the page asks for the sign-up's password (TM-ACCOUNTS-12).
    assert sc.post("/strata/v1/verify", json={"token": link.split("token=")[1]}).status_code == 403
    r = sc.post("/strata/v1/verify", json={"token": link.split("token=")[1], "password": "pw-long-enough"})
    assert r.status_code == 200 and r.json()["account"]["email"] == "new@example.com"
    # A link works once.
    assert sc.post("/strata/v1/verify", json={"token": link.split("token=")[1]}).status_code == 422
    r = sc.post("/strata/v1/signin", json={"email": "new@example.com", "password": "pw-long-enough"})
    assert r.status_code == 200 and r.json()["session"].startswith("sts_")
    assert sc.post("/strata/v1/signin", json={"email": "new@example.com", "password": "wrong"}).status_code == 401


def test_the_link_expires_after_ten_minutes(sc):
    r = sc.post("/strata/v1/signup", json={"email": "late@example.com", "password": "pw-long-enough"})
    token = r.json()["delivery"]["link"].split("token=")[1]
    clock.advance(11 * 60)
    r = sc.post("/strata/v1/verify", json={"token": token, "password": "pw-long-enough"})
    assert r.status_code == 422 and "expired" in r.json()["error"]["message"]


def test_sign_up_doesnt_reveal_who_has_an_account(sc):
    account(sc, "taken@example.com")
    r = sc.post("/strata/v1/signup", json={"email": "taken@example.com", "password": "another-password"})
    assert r.status_code == 202 and r.json()["status"] == "check_your_email" and "delivery" not in r.json()
    # ... and the existing password still works: a stranger can't take the account over.
    assert sc.post("/strata/v1/signin", json={"email": "taken@example.com",
                                              "password": "correct horse"}).status_code == 200


def test_repeated_wrong_passwords_lock_the_account_for_a_while(sc):
    account(sc, "lock@example.com")
    for _ in range(10):
        sc.post("/strata/v1/signin", json={"email": "lock@example.com", "password": "nope"})
    r = sc.post("/strata/v1/signin", json={"email": "lock@example.com", "password": "correct horse"})
    assert r.status_code == 401  # the same answer as an unknown address (threat model TM-ACCOUNTS-4)
    clock.advance(16 * 60)
    assert sc.post("/strata/v1/signin", json={"email": "lock@example.com",
                                              "password": "correct horse"}).status_code == 200


def test_an_organization_is_a_tenant_and_the_dashboard_works_through_v1(sc, sapp):
    s = account(sc)
    o, t, h = org(sc, s, "Acme Labs", "pro")
    assert o["plan"] == "pro" and o["name"] == "Acme Labs" and o["role"] == "owner"
    me = sc.get("/strata/v1/me", headers=s).json()
    assert [x["id"] for x in me["organizations"]] == [o["id"]]
    # The short-lived token is an ordinary control-plane credential for that tenant.
    r = sc.get(f"/v1/tenants/{o['id']}", headers=h)
    assert r.status_code == 200 and r.json()["plan"] == "payg"
    assert t["expires_in_s"] == 3600 and t["workspace_id"]
    # Another account can't get a token for it.
    s2 = account(sc, "other@example.com")
    assert sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=s2).status_code == 404
    # The onboarding reply's owner token is revoked: Strata only hands out short-lived ones.
    from sqlalchemy import select

    from control_plane.models import Credential

    with sapp.state.platform.sessions() as db:
        creds = list(db.scalars(select(Credential).where(Credential.tenant_id == o["id"])))
        assert all(c.revoked_at or c.expires_at for c in creds)


def test_signing_out_ends_the_session(sc):
    s = account(sc)
    assert sc.get("/strata/v1/me", headers=s).status_code == 200
    sc.post("/strata/v1/signout", headers=s)
    assert sc.get("/strata/v1/me", headers=s).status_code == 401


def test_the_website_and_dashboard_are_served(sc):
    r = sc.get("/")
    assert r.status_code == 200 and "Strata" in r.text
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert sc.get("/dashboard/project/prj_x/tables").status_code == 200
    assert sc.get("/strata-static/../app.py").status_code == 404


def test_without_a_real_engine_the_data_plane_says_so(sc):
    if MERCURY_URL:
        pytest.skip("this server has a real engine")
    r = sc.get("/p/prj_00000000000000000000/rest/v1/todos")
    assert r.status_code == 503 and "simulated" in r.json()["error"]["message"]


# ---- a project's backend, on real Postgres --------------------------------------------------------------

@pytest.fixture
def project(sc, sapp):
    s = account(sc)
    o, t, h = org(sc, s)
    run(sapp, 5)  # the organization finishes onboarding
    r = sc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "todo-app"}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    run(sapp)
    assert sc.get(f"/v1/projects/{pid}", headers=h).json()["state"] == "ready"
    api = sc.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    base = api["url"].split("://", 1)[1].split("/", 1)[1]
    # These tests use end-user sign-up as it was before confirmation emails (a project from before
    # them): signing up signs in. tests/test_strata_email_verify.py covers confirmation.
    r = sc.patch(f"/strata/v1/projects/{pid}/auth/settings", json={"confirm_email": False}, headers=h)
    assert r.status_code == 200, r.text
    return {"pid": pid, "h": h, "base": "/" + base, "anon": {"apikey": api["anon_key"]},
            "service": {"apikey": api["service_role_key"]}, "api": api}


def sql(sc, p, query):
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": query}, headers=p["service"])
    assert r.status_code == 200, r.text
    return r.json()


@needs_pg
def test_rest_api_from_a_table_made_in_the_sql_editor(sc, project):
    p = project
    sql(sc, p, "create table todos (id bigint generated always as identity primary key, title text not null, "
               "done boolean not null default false, owner uuid default auth.uid())")
    b, svc = p["base"], p["service"]
    r = sc.post(f"{b}/rest/v1/todos", json=[{"title": "write tests"}, {"title": "ship"}],
                headers={**svc, "Prefer": "return=representation"})
    assert r.status_code == 201, r.text
    assert [x["title"] for x in r.json()] == ["write tests", "ship"] and r.json()[0]["done"] is False
    r = sc.get(f"{b}/rest/v1/todos?select=id,title&title=eq.ship", headers=svc)
    assert r.json() == [{"id": 2, "title": "ship"}]
    r = sc.patch(f"{b}/rest/v1/todos?id=eq.1", json={"done": True}, headers={**svc, "Prefer": "return=representation"})
    assert r.json()[0]["done"] is True
    r = sc.get(f"{b}/rest/v1/todos?order=id.desc&limit=1", headers={**svc, "Prefer": "count=exact"})
    assert r.json()[0]["id"] == 2 and r.headers["content-range"] == "0-0/2"
    assert sc.get(f"{b}/rest/v1/todos?done=is.true", headers=svc).json()[0]["id"] == 1
    assert len(sc.get(f"{b}/rest/v1/todos?id=in.(1,2)", headers=svc).json()) == 2
    assert sc.delete(f"{b}/rest/v1/todos", headers=svc).status_code == 422          # needs a filter
    assert sc.delete(f"{b}/rest/v1/todos?id=eq.2", headers=svc).status_code == 204
    assert sc.get(f"{b}/rest/v1/nope", headers=svc).status_code == 404
    assert sc.get(f"{b}/rest/v1/todos?bogus=eq.1", headers=svc).status_code == 422
    # Upsert on the primary key.
    r = sc.post(f"{b}/rest/v1/todos?on_conflict=id", json={"id": 1, "title": "renamed"},
                headers={**svc, "Prefer": "resolution=merge-duplicates,return=representation"})
    assert r.status_code in (201, 422), r.text  # identity "always" columns can't be written: a clear error
    # Functions are callable.
    sql(sc, p, "create function add(a int, b int) returns int language sql as $$ select a + b $$")
    assert sc.post(f"{b}/rest/v1/rpc/add", json={"a": 2, "b": 3}, headers=svc).json() == 5
    sql(sc, p, "create function answer() returns int language sql as $$ select 42 $$")
    r = sc.post(f"{b}/rest/v1/rpc/answer", json={}, headers=svc)
    assert r.status_code == 200 and r.json() == 42, r.text      # no arguments: was a 500
    schema = sc.get(f"{b}/rest/v1/", headers=svc).json()
    assert [t["name"] for t in schema["tables"]] == ["todos"] and schema["functions"][0]["name"] == "add"


@needs_pg
def test_row_level_security_decides_what_anon_and_signed_in_users_see(sc, project):
    p = project
    b, anon = p["base"], p["anon"]
    sql(sc, p, """create table notes (id serial primary key, body text, owner uuid not null default auth.uid());
                  alter table notes enable row level security;
                  create policy "own notes" on notes for all using (owner = auth.uid()) with check (owner = auth.uid());""")
    # Without a signed-in user, nothing is visible and nothing can be written.
    assert sc.get(f"{b}/rest/v1/notes", headers=anon).json() == []
    r = sc.post(f"{b}/rest/v1/notes", json={"body": "x"}, headers=anon)
    assert r.status_code in (422, 403)
    # Two end users sign up through the project's auth API.
    ann = sc.post(f"{b}/auth/v1/signup", json={"email": "ann@example.com", "password": "ann-secret"}, headers=anon)
    assert ann.status_code == 200, ann.text
    bob = sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "bob@example.com", "password": "x"},
                  headers=anon)
    assert bob.status_code == 401
    bob = sc.post(f"{b}/auth/v1/signup", json={"email": "bob@example.com", "password": "bob-secret"}, headers=anon)
    as_ann = {**anon, "Authorization": f"Bearer {ann.json()['access_token']}"}
    as_bob = {**anon, "Authorization": f"Bearer {bob.json()['access_token']}"}
    assert sc.post(f"{b}/rest/v1/notes", json={"body": "ann's"}, headers=as_ann).status_code == 201
    assert sc.post(f"{b}/rest/v1/notes", json={"body": "bob's"}, headers=as_bob).status_code == 201
    assert [n["body"] for n in sc.get(f"{b}/rest/v1/notes", headers=as_ann).json()] == ["ann's"]
    assert [n["body"] for n in sc.get(f"{b}/rest/v1/notes", headers=as_bob).json()] == ["bob's"]
    # Bob can't change Ann's note: the filter matches nothing he may see.
    r = sc.patch(f"{b}/rest/v1/notes?body=eq.ann's", json={"body": "hacked"},
                 headers={**as_bob, "Prefer": "return=representation"})
    assert r.json() == []
    # The service key sees everything; auth.users is never exposed through REST.
    assert len(sc.get(f"{b}/rest/v1/notes", headers=p["service"]).json()) == 2
    assert sc.get(f"{b}/rest/v1/users", headers=p["service"]).status_code == 404
    # Sign in again, refresh, read the user, sign out.
    r = sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "ann@example.com", "password": "ann-secret"},
                headers=anon)
    assert r.status_code == 200
    me = sc.get(f"{b}/auth/v1/user", headers={**anon, "Authorization": f"Bearer {r.json()['access_token']}"})
    assert me.json()["email"] == "ann@example.com"
    r2 = sc.post(f"{b}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": r.json()["refresh_token"]},
                 headers=anon)
    assert r2.status_code == 200
    # A refresh token works once.
    assert sc.post(f"{b}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": r.json()["refresh_token"]},
                   headers=anon).status_code == 401
    users = sc.get(f"{b}/auth/v1/admin/users", headers=p["service"]).json()
    assert users["total"] == 2 and "T" in users["users"][0]["created_at"]
    assert sc.get(f"{b}/auth/v1/admin/users", headers=anon).status_code == 403


@needs_pg
def test_keys_are_per_project_and_rotating_them_retires_the_old_ones(sc, project, sapp):
    p = project
    b = p["base"]
    assert sc.get(f"{b}/rest/v1/", headers={"apikey": "not-a-key"}).status_code == 401
    assert sc.get(f"{b}/rest/v1/").status_code == 401
    # A token made for this project but signed with another secret is refused.
    from control_plane.strata import tokens

    forged = tokens.sign({"ref": p["pid"], "role": "service_role", "gen": 1}, "guess")
    assert sc.get(f"{b}/pg/v1/tables", headers={"apikey": forged}).status_code == 401
    # The anon key can't run SQL.
    assert sc.post(f"{b}/pg/v1/query", json={"query": "select 1"}, headers=p["anon"]).status_code == 403
    r = sc.post(f"/strata/v1/projects/{p['pid']}/api:rotate", headers=p["h"])
    assert r.status_code == 200 and r.json()["generation"] == 2
    assert sc.get(f"{b}/rest/v1/", headers=p["service"]).status_code == 401
    assert sc.get(f"{b}/rest/v1/", headers={"apikey": r.json()["service_role_key"]}).status_code == 200


@needs_pg
def test_storage_buckets_files_and_public_links(sc, project):
    p = project
    b, svc, anon = p["base"], p["service"], p["anon"]
    assert sc.post(f"{b}/storage/v1/bucket", json={"name": "avatars", "public": True}, headers=svc).status_code == 201
    assert sc.post(f"{b}/storage/v1/bucket", json={"name": "private"}, headers=svc).status_code == 201
    # Row-level security on storage.objects: with no policies, only the service key may upload.
    assert sc.post(f"{b}/storage/v1/object/private/a.txt", content=b"x", headers=anon).status_code in (422, 403)
    r = sc.post(f"{b}/storage/v1/object/avatars/u/1.png", content=b"\x89PNG...",
                headers={**svc, "Content-Type": "image/png"})
    assert r.status_code == 200, r.text
    sc.post(f"{b}/storage/v1/object/private/secret.txt", content=b"top secret", headers=svc)
    assert sc.get(f"{b}/storage/v1/object/public/avatars/u/1.png").content == b"\x89PNG..."
    assert sc.get(f"{b}/storage/v1/object/public/private/secret.txt").status_code == 404
    assert sc.get(f"{b}/storage/v1/object/private/secret.txt", headers=svc).content == b"top secret"
    listed = sc.post(f"{b}/storage/v1/object/list/avatars", json={"prefix": "u/"}, headers=svc).json()
    # As storage-api: the prefix is a folder, names are relative to it, a subfolder is one entry.
    assert [o["name"] for o in listed] == ["1.png"] and listed[0]["size"] == 7
    root = sc.post(f"{b}/storage/v1/object/list/avatars", json={"prefix": ""}, headers=svc).json()
    assert [(o["name"], o["id"]) for o in root] == [("u", None)]
    assert sc.delete(f"{b}/storage/v1/bucket/avatars", headers=svc).status_code == 409   # not empty
    assert sc.delete(f"{b}/storage/v1/object/avatars/u/1.png", headers=svc).status_code == 200
    assert sc.delete(f"{b}/storage/v1/bucket/avatars", headers=svc).status_code == 200
    assert sc.post(f"{b}/storage/v1/object/private/../x", content=b"x", headers=svc).status_code in (422, 404)
    buckets = sc.get(f"{b}/storage/v1/bucket", headers=svc).json()
    assert [x["name"] for x in buckets] == ["private"] and buckets[0]["objects"] == 1


@needs_pg
def test_sql_editor_reports_rows_errors_and_tables(sc, project):
    p = project
    out = sql(sc, p, "create table t (a int); insert into t values (1), (2); select a, a * 2 as b from t order by a")
    assert out["columns"] == ["a", "b"] and out["rows"] == [[1, 2], [2, 4]]
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": "select * from missing"}, headers=p["service"])
    # A missing relation in a submitted query is a bad request (400 undefined_table), not a 404.
    assert r.status_code == 400 and "missing" in r.json()["error"]["message"]
    assert r.json()["error"]["code"] == "undefined_table"
    tables = sc.get(f"{p['base']}/pg/v1/tables", headers=p["service"]).json()["tables"]
    assert tables[0]["name"] == "t" and tables[0]["columns"][0]["name"] == "a" and tables[0]["rls_enabled"] is False
    sql(sc, p, "create table ids (id bigint generated by default as identity primary key)")
    ids = next(t for t in sc.get(f"{p['base']}/pg/v1/tables", headers=p["service"]).json()["tables"] if t["name"] == "ids")
    assert ids["columns"][0]["identity"] is True and "identity" in ids["columns"][0]["default"]
    # The project's role can't reach outside its database.
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": "create role x superuser"}, headers=p["service"])
    assert r.status_code in (422, 403)


@needs_pg
def test_another_organization_cant_reach_the_project(sc, project):
    s2 = account(sc, "mallory@example.com")
    _, _, h2 = org(sc, s2, "Mallory Inc")
    assert sc.get(f"/strata/v1/projects/{project['pid']}/api", headers=h2).status_code in (403, 404)


@needs_pg
def test_an_idle_project_scales_to_zero_and_wakes_on_the_next_request(sc, project, sapp):
    p = project
    sql(sc, p, "create table hits (n int)")
    clock.advance(400)  # longer than the free plan's idle window
    run(sapp, 5)
    from control_plane.models import Resource
    from sqlalchemy import select

    with sapp.state.platform.sessions() as db:
        ep = db.scalars(select(Resource).where(Resource.project_id == p["pid"], Resource.name == "main-rw")).one()
        assert ep.state == "suspended"
    r = sc.get(f"{p['base']}/rest/v1/hits", headers=p["service"])
    assert r.status_code == 503 and r.headers.get("retry-after")
    run(sapp, 5)
    r = sc.get(f"{p['base']}/rest/v1/hits", headers=p["service"])
    assert r.json() == [], r.text


@needs_pg
def test_deleting_a_project_leaves_no_database_roles_files_or_keys(sc, project, sapp):
    """A deleted project's database, its login, owner, anon and authenticated roles, its stored
    files and its API-key secret are all gone."""
    from pathlib import Path

    import psycopg
    from sqlalchemy import select

    from control_plane.models import Resource, Secret, StrataProjectKey

    p = project
    sql(sc, p, "create table x (a int)")
    sc.post(f"{p['base']}/storage/v1/bucket", json={"name": "b"}, headers=p["service"])
    sc.post(f"{p['base']}/storage/v1/object/b/f.txt", content=b"hi", headers=p["service"])
    files = Path(sapp.state.platform.settings.data_dir) / "strata" / p["pid"]
    assert files.exists()
    with sapp.state.platform.sessions() as db:
        ep = db.scalars(select(Resource).where(Resource.project_id == p["pid"], Resource.name == "main-rw")).one()
        dbname, login = ep.outputs["database"], ep.outputs["user"]
        key_ref = db.get(StrataProjectKey, p["pid"]).secret_ref
    with psycopg.connect(MERCURY_URL, autocommit=True) as conn:
        owner = conn.execute("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = %s",
                             (dbname,)).fetchone()[0]
    assert sc.delete(f"/v1/projects/{p['pid']}", headers=p["h"]).status_code == 202
    run(sapp)
    with psycopg.connect(MERCURY_URL, autocommit=True) as conn:
        assert not conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (dbname,)).fetchone()
        left = [r[0] for r in conn.execute("SELECT rolname FROM pg_roles WHERE rolname = ANY(%s) OR rolname LIKE %s",
                                           ([login, owner], owner + "\\_%")).fetchall()]
        assert left == []
    assert not files.exists()
    with sapp.state.platform.sessions() as db:
        assert db.get(StrataProjectKey, p["pid"]) is None
        assert db.get(Secret, key_ref.split("/")[-1].split("#")[0]).deleted_at is not None
    assert sc.get(f"{p['base']}/rest/v1/", headers=p["service"]).status_code == 404
