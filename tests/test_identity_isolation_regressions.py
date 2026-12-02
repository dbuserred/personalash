"""Identity isolation regressions:

  * an end user's MCP execute_sql (read-only, RLS) rewriting request.jwt.claims with set_config to read
    another user's rows: auth.uid() trusted a setting the caller could change (TM-DATAPLANE-11);
  * api:rotate promises "the old ones ... stop working at once", but only the serving process's
    connection cache was dropped: another API pod kept accepting the old service_role key for up to
    60 s (TM-DATAPLANE-12);
  * control-plane OIDC SSO looked the IdP subject (issuer|sub) up across all tenants, so one person
    couldn't sign in to two tenants that use the same identity provider (TEN-02).
"""
import dataclasses

import psycopg
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from control_plane import create_app
from control_plane.db import make_engine
from tests.conftest import MERCURY_URL
from tests.test_signin import _configure, _sso, github, idp, settings  # noqa: F401
from tests.test_strata import account, needs_pg, org, run
from tests.test_strata_oauth_server import (NOTES_SQL, PUBLIC, add_user, bearer, enable, new_client, p, sc,  # noqa: F401
                                            sign_in_app, sql, oapp, dns)


# ---- end-user SQL can't rewrite its claims or its role ---------------------------------------------------

def _mcp_sql(sc, p, token, q):
    r = sc.post(f"{p['base']}/mcp", headers=bearer(token), json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "execute_sql", "arguments": {"query": q}}})
    return r.json()["result"]


@needs_pg
def test_enduser_mcp_sql_can_impersonate_another_user_via_set_config(sc, p):
    enable(sc, p)
    c = new_client(sc, p)
    alice, bob = add_user(sc, p), add_user(sc, p, "bob@example.com", "bob-password")
    sql(sc, p, NOTES_SQL)
    sql(sc, p, f"insert into public.notes (user_id, body) values ('{alice['id']}', 'alice note'), "
               f"('{bob['id']}', 'bob secret')")
    res = f"{PUBLIC}/p/{p['pid']}/mcp"
    t = sign_in_app(sc, p, c, alice, scope="mcp", resource=res)["access_token"]
    q = ("with s as materialized (select set_config('request.jwt.claims', "
         f"'{{\"sub\":\"{bob['id']}\",\"role\":\"authenticated\"}}', true) as x) "
         "select n.body from s cross join lateral (select body from public.notes) n")
    r = sc.post(f"{p['base']}/mcp", headers=bearer(t), json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                            "params": {"name": "execute_sql", "arguments": {"query": q}}})
    rows = r.json()["result"].get("structuredContent", {}).get("rows")
    assert ["bob secret"] not in (rows or []), f"alice read bob's row through RLS: {rows}"

    # Nor through the role: set_config('role', ...) back to the owner the endpoint login belongs to,
    # a DO block's SET, or a SET statement. Her own rows still read, through auth.uid() and auth.jwt().
    owner = sql(sc, p, "select current_user")[0][0]
    for q in (f"select set_config('role', '{owner}', true), (select string_agg(body, ',') from public.notes)",
              f"do $$ begin set local role \"{owner}\"; raise exception '%', (select string_agg(body, ',') "
              "from public.notes); end $$",
              "/* x */ (do $$ begin perform 1; end $$)",
              "set request.jwt.claims = '{}'",
              f"select query_to_xml('set role \"{owner}\"', true, true, '')"):
        out = _mcp_sql(sc, p, t, q)
        assert out["isError"] is True and "bob secret" not in str(out), (q, out)
    out = _mcp_sql(sc, p, t, "-- mine\n (select body, auth.uid()::text, auth.jwt() ->> 'role', auth.role() "
                             "from public.notes)")
    assert out["structuredContent"]["rows"] == [["alice note", alice["id"], "authenticated", "authenticated"]], out


@needs_pg
def test_rest_and_rpc_claims_hold_and_set_config_is_the_platforms(sc, p):
    """REST and RPC as a signed-in user: policies see the token's claims, and a function the user
    calls (SECURITY INVOKER) can't change them; the SQL editor (the owner) still calls set_config."""
    alice, bob = add_user(sc, p), add_user(sc, p, "bob@example.com", "bob-password")
    sql(sc, p, NOTES_SQL)
    sql(sc, p, f"insert into public.notes (user_id, body) values ('{alice['id']}', 'alice note'), "
               f"('{bob['id']}', 'bob secret')")
    sql(sc, p, "create function public.spoof(sub text) returns setof text language sql as $f$ "
               "select set_config('request.jwt.claims', json_build_object('sub', sub, 'role', 'authenticated')::text, "
               "true); select body from public.notes $f$")
    sql(sc, p, "create function public.me() returns text language sql stable as $f$ "
               "select auth.uid()::text || ' ' || auth.role() $f$")
    tok = sc.post(f"{p['base']}/auth/v1/token", params={"grant_type": "password"}, headers=p["anon"],
                  json={"email": "alice@example.com", "password": "alice-password"}).json()["access_token"]
    h = {**p["anon"], "Authorization": f"Bearer {tok}"}
    assert sc.get(f"{p['base']}/rest/v1/notes", params={"select": "body"}, headers=h).json() == [{"body": "alice note"}]
    r = sc.post(f"{p['base']}/rest/v1/rpc/spoof", json={"sub": bob["id"]}, headers=h)
    assert r.status_code >= 400 and "bob secret" not in r.text, r.text
    assert sc.post(f"{p['base']}/rest/v1/rpc/me", json={}, headers=h).json() == f"{alice['id']} authenticated"
    r = sc.post(f"{p['base']}/rest/v1/rpc/spoof", json={"sub": bob["id"]}, headers=p["anon"])
    assert r.status_code >= 400 and "bob secret" not in r.text, r.text
    assert sql(sc, p, "select set_config('app.x', 'y', true)") == [["y"]]  # the owner keeps it
    roles = sql(sc, p, "select r.rolname from pg_roles r where r.rolname like current_user || '%' and "
                       "has_function_privilege(r.oid, 'pg_catalog.set_config(text, text, boolean)', 'EXECUTE')")
    have = {x[0] for x in roles}
    owner = sql(sc, p, "select current_user")[0][0]
    assert owner in have and not have & {f"{owner}_anon", f"{owner}_authenticated", f"{owner}_readonly"}, have

    # A project set up before this: PUBLIC still had set_config. The next process's bootstrap takes it away.
    dbname = sql(sc, p, "select current_database()")[0][0]
    with psycopg.connect(MERCURY_URL.rsplit("/", 1)[0] + "/" + dbname, autocommit=True) as conn:
        conn.execute("GRANT EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) TO PUBLIC")
    r = sc.post(f"{p['base']}/rest/v1/rpc/spoof", json={"sub": bob["id"]}, headers=h)
    assert r.status_code == 200 and "bob secret" in r.text  # what it was
    sc.app.state.strata_ready.clear()
    sc.app.state.strata_cache.clear()
    r = sc.post(f"{p['base']}/rest/v1/rpc/spoof", json={"sub": bob["id"]}, headers=h)
    assert r.status_code >= 400 and "bob secret" not in r.text, r.text
    assert sql(sc, p, "select has_function_privilege('public', 'pg_catalog.set_config(text, text, boolean)', "
                      "'EXECUTE')") == [[False]]


# ---- rotated keys stop on every API process ---------------------------------------------------------------

SHARED = MERCURY_URL.rsplit("/", 1)[0] + "/cpshared" if MERCURY_URL else ""


@pytest.fixture
def two_pods(settings):  # noqa: F811
    with psycopg.connect(MERCURY_URL, autocommit=True) as conn:
        if not conn.execute("SELECT 1 FROM pg_database WHERE datname = 'cpshared'").fetchone():
            conn.execute("CREATE DATABASE cpshared")
    eng = make_engine(SHARED)
    with eng.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    eng.dispose()
    s = dataclasses.replace(settings, database_url=SHARED, strata_show_links=True)
    a1 = create_app(s)
    a2 = create_app(dataclasses.replace(s, controller_interval=0))
    with TestClient(a1) as c1, TestClient(a2) as c2:
        yield a1, c1, a2, c2
        from tests.test_strata_github import drop_databases

        drop_databases(a1)


@needs_pg
def test_rotated_service_key_still_works_on_another_pod(two_pods):
    a1, c1, a2, c2 = two_pods
    s = account(c1)
    o, t, h = org(c1, s)
    run(a1, 5)
    r = c1.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "todo"}, headers=h)
    pid = r.json()["project"]["id"]
    run(a1)
    api = c1.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    old = {"apikey": api["service_role_key"]}
    assert c2.post(f"/p/{pid}/pg/v1/query", json={"query": "select 1"}, headers=old).status_code == 200  # pod 2 warm
    r = c1.post(f"/strata/v1/projects/{pid}/api:rotate", headers=h)
    assert r.status_code == 200
    assert c1.post(f"/p/{pid}/pg/v1/query", json={"query": "select 1"}, headers=old).status_code == 401  # pod 1
    r = c2.post(f"/p/{pid}/pg/v1/query", json={"query": "select 1"}, headers=old)
    assert r.status_code == 401, f"pod 2 still accepts the rotated service_role key: {r.status_code}"
    new = {"apikey": c1.get(f"/strata/v1/projects/{pid}/api", headers=h).json()["service_role_key"]}
    assert c2.post(f"/p/{pid}/pg/v1/query", json={"query": "select 1"}, headers=new).status_code == 200


# ---- SSO: one IdP subject, several tenants ----------------------------------------------------------------

def test_same_idp_user_cannot_sso_into_a_second_tenant(client, paid_tenant, idp):  # noqa: F811
    """Two tenants use the same identity provider (one Okta/Entra/Google issuer, each its own client).
    A person who is a member of both signs in to A, then to B: B refused, because the lookup by
    external_id (issuer|sub) was global and found A's principal; JIT couldn't create B's either (unique)."""
    a, b = paid_tenant(), paid_tenant()
    _configure(client, a, idp)
    _configure(client, b, idp)
    assert _sso(client, a.tenant_id, idp, sub="ana", email="ana@corp.example").status_code == 200
    r = _sso(client, b.tenant_id, idp, sub="ana", email="ana@corp.example")
    assert r.status_code == 200, f"{r.status_code} {r.text[:200]}"
    assert r.json()["user"]["tenant_id"] == b.tenant_id
    # Each tenant's principal is its own, and signing in again reaches the same one.
    again = _sso(client, a.tenant_id, idp, sub="ana", email="ana@corp.example").json()["user"]
    assert again["tenant_id"] == a.tenant_id and again["id"] != r.json()["user"]["id"]
    assert _sso(client, b.tenant_id, idp, sub="ana", email="ana@corp.example").json()["user"]["id"] == \
        r.json()["user"]["id"]


def test_invited_member_of_second_tenant_cannot_link(client, paid_tenant, idp):  # noqa: F811
    a, b = paid_tenant(), paid_tenant()
    _configure(client, a, idp)
    _configure(client, b, idp, jit=False)
    inv = client.post(f"/v1/tenants/{b.tenant_id}/members", headers=b.h,
                      json={"email": "ana@corp.example", "name": "Ana", "role": "member"}).json()
    assert _sso(client, a.tenant_id, idp, sub="ana", email="ana@corp.example").status_code == 200
    r = _sso(client, b.tenant_id, idp, sub="ana", email="ana@corp.example")
    assert r.status_code == 200 and r.json()["user"]["id"] == inv["principal"]["id"], f"{r.status_code} {r.text[:200]}"


def test_a_git_identity_stays_one_principal(app):
    """Git sign-in finds its principal without a tenant: "github|<id>" stays unique across tenants."""
    from sqlalchemy.exc import IntegrityError

    from control_plane.models import Principal, Tenant

    with app.state.platform.sessions() as db:
        t1, t2 = Tenant(name="g1", slug="g-one", home_region="us-east-1"), Tenant(name="g2", slug="g-two", home_region="us-east-1")
        db.add_all([t1, t2])
        db.flush()
        db.add_all([Principal(tenant_id=t1.id, kind="user", name="a", external_id="https://idp.example|x"),
                    Principal(tenant_id=t2.id, kind="user", name="b", external_id="https://idp.example|x"),
                    Principal(tenant_id=t1.id, kind="user", name="c", external_id="github|7")])
        db.flush()
        db.add(Principal(tenant_id=t2.id, kind="user", name="d", external_id="github|7"))
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()
