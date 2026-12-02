"""SQL run as a role below the project's owner can't switch back to the owner (TM-DATAPLANE-13).

Project database sessions used to log in as the endpoint login, a member of the owner role, and
SET LOCAL ROLE down to `<owner>_readonly` (agents' and the assistant's read-only execute_sql, a
viewer's notebook cell, dashboard widgets, Pipelines' readers, the Database page's reads) or
`authenticated` (an app user's MCP execute_sql). Postgres checks SET ROLE against the session's
login, so the caller's SQL could become the owner again: `DO $$ BEGIN SET LOCAL ROLE <owner> ...`,
RESET ROLE, or a function of the project's that runs a SET. As the owner it read auth.users'
password hashes and every row past row-level security.

Now those paths connect as `<owner>_readonly_login` / `<owner>_authenticated_login`, members of that
one role and nothing else (dataplane.ProjectDB.connect_isolated), and the SQL must be one query
(strata/sqlguard.py). The engine tests need a real Postgres (CP_TEST_MERCURY_URL); the statement
checks run without one.
"""
import psycopg
import pytest

from control_plane import errors
from control_plane.strata import notebooks as NB
from control_plane.strata.sqlguard import check_query, segments
from tests.conftest import MERCURY_URL
from tests.test_strata import needs_pg
from tests.test_strata_ai import FakeClaude, Resp, agent_token, call
from tests.test_strata_notebooks import new as new_notebook, run_cell, viewer
from tests.test_strata_oauth_server import (NOTES_SQL, PUBLIC, add_user, bearer, enable, new_client, oapp, p,  # noqa: F401
                                            sc, sign_in_app, sql)

# What a caller might send to leave its role. `{o}` is the owner's name.
ESCAPES = {
    "do block": 'do $$ begin set local role "{o}"; raise exception \'%\', (select string_agg(encrypted_password, \',\') '
                'from auth.users); end $$',
    "set role": 'set role "{o}"',
    "set local role": 'set local role "{o}"',
    "reset role": "reset role",
    "set session authorization": 'set session authorization "{o}"',
    "multi-statement": 'select 1; set local role "{o}"; select encrypted_password from auth.users',
    "data-modifying cte": "with d as (delete from public.notes returning body) select * from d",
    "set_config role": "select set_config('role', '{o}', true), (select string_agg(encrypted_password, ',') "
                       "from auth.users)",
    "pg_settings": "with s as (update pg_settings set setting = '{o}' where name = 'role' returning 1) "
                   "select encrypted_password from auth.users",
    "explain analyze": "explain analyze select public.escalate('{o}')",
    "comment then do": '/* hi */ (do $$ begin set local role "{o}"; end $$)',
    "select into": "select encrypted_password into public.stolen from auth.users",
    # One SELECT the statement check lets through: the project's own function runs the SET. Only
    # the login it runs on stops it.
    "function set role": "select public.escalate('{o}')",
    "function reset role": "select public.unset()",
    "function set_config": "select public.via_set_config('{o}')",
}
ESCALATE_SQL = """
create function public.escalate(r text) returns text language plpgsql as $f$
begin
  execute format('set local role %I', r);
  return current_user || ':' || (select string_agg(encrypted_password, ',') from auth.users);
end $f$;
create function public.unset() returns text language plpgsql as $f$
begin
  reset role;
  return current_user || ':' || (select string_agg(encrypted_password, ',') from auth.users);
end $f$;
create function public.via_set_config(r text) returns text language plpgsql as $f$
begin
  perform set_config('role', r, true);
  return current_user || ':' || (select string_agg(encrypted_password, ',') from auth.users);
end $f$;
"""


# ---- the statement check (no engine) ---------------------------------------------------------------

READS = ["select 1", "SELECT 1;", " -- note\n (select 1)", "with a as (select 1) select * from a", "explain select 1",
         "explain (format json, costs off) select 1", "explain verbose select 1", "table notes", "values (1), (2)",
         "show search_path", "select 'update; set role x' as s", 'select "delete" from t', "select $$ ; do $$",
         "select $a$ $$ ; $a$", "select e'it\\'s; set role x'", "select 1 /* ; nested /* x */ */",
         "select a$$b from t", "select $1::int"]
REFUSED = ["set role x", "SET LOCAL ROLE x", "reset role", "set session authorization x",
           "do $$ begin set local role x; end $$", "select 1; set role x", "select 1; select 2",
           "explain analyze select 1", "explain (analyze) select 1", "explain (costs off, analyse true) select 1",
           "explain delete from t", "with d as (delete from t returning *) select * from d",
           "with x as (select 1) delete from t", "with d as not materialized (update t set a = 1 returning *) select 1",
           "select * into t2 from t", "select * from t for update", "select set_config('role', 'x', true)",
           "select pg_catalog.set_config('request.jwt.claims', '{}', true)",
           "update pg_settings set setting = 'x' where name = 'role'", "call p()", "copy t to stdout", "lock t",
           "begin", "commit", "prepare s as select 1", "select 'unterminated", "select 1 /* open", "select $a$ x",
           "  ", "/* c */ do $$ $$", "(do $$ begin perform 1; end $$)", "listen x", "select a$$b; set role x",
           "select x$$ ; set role x; --$$", "select 1;;select 2", "explain execute s",
           "merge into t using s on true when matched then delete", "select 1 ; -- trailing\n set role x"]


def test_the_statement_check_takes_one_query_and_nothing_else():
    for q in READS:
        check_query(q)
    for q in REFUSED:
        with pytest.raises(errors.InvalidRequest):
            check_query(q)
    # A write is refused as Postgres refuses one in a READ ONLY transaction (the assistant then asks
    # the person to approve it); a second statement as a syntax error.
    with pytest.raises(errors.InvalidRequest) as e:
        check_query("do $$ begin end $$")
    assert e.value.details["pg_code"] == "25006"
    with pytest.raises(errors.InvalidRequest) as e:
        check_query("select 1; select 2")
    assert e.value.details["pg_code"] == "42601"
    # One tokenizer: the notebooks' placeholders use it, and it covers the text exactly.
    q = "select 'a' || $x$b$x$ || \"c\" -- d\n/* e */ || {{n}}"
    assert "".join(t for _, t in segments(q)) == q and NB.placeholders(q) == ["n"]


# ---- on the engine ----------------------------------------------------------------------------------

def _setup(sc, p):
    """Two users, their notes under row-level security, the owner's functions that SET a role, and
    the password hashes nobody below the owner may see."""
    alice, bob = add_user(sc, p), add_user(sc, p, "bob@example.com", "bob-password")
    sql(sc, p, NOTES_SQL)
    sql(sc, p, f"insert into public.notes (user_id, body) values ('{alice['id']}', 'alice note'), "
               f"('{bob['id']}', 'bob secret')")
    sql(sc, p, ESCALATE_SQL)
    owner = sql(sc, p, "select current_user")[0][0]
    hashes = [r[0] for r in sql(sc, p, "select encrypted_password from auth.users")]
    assert len(hashes) == 2 and all(hashes)
    return owner, hashes, alice, bob


def _leaked(out, owner: str, hashes: list[str]) -> list[str]:
    text = str(out)
    return [h for h in hashes if h in text] + ([f"{owner}:"] if f"{owner}:" in text else [])


def _refused_all(run, owner, hashes, skip=()):
    """Every escape fails, and neither a hash nor `<owner>:` (escalate's current_user) comes back."""
    for name, q in ESCAPES.items():
        if name in skip:
            continue
        ok, out = run(q.format(o=owner))
        assert not ok, f"{name}: ran: {out}"
        assert not _leaked(out, owner, hashes), f"{name}: leaked: {out}"


@needs_pg
def test_read_only_agent_cannot_become_the_owner(sc, p):
    owner, hashes, _, _ = _setup(sc, p)
    tok = agent_token(sc, p)["token"]

    def run(q):
        res = call(sc, p, tok, "execute_sql", query=q)
        return not res["isError"], res

    _refused_all(run, owner, hashes)
    # It is the read-only role, on a login that is nothing more.
    rows = call(sc, p, tok, "execute_sql", query="select current_user, session_user")["structuredContent"]["rows"]
    assert rows == [[f"{owner}_readonly", f"{owner}_readonly_login"]], rows
    res = call(sc, p, tok, "execute_sql", query="select encrypted_password from auth.users")
    assert res["isError"] and "permission denied" in str(res)
    # Nothing was changed, and the read-only role still reads past RLS, as it always has (TM-AI-3).
    assert sql(sc, p, "select count(*) from public.notes") == [[2]]
    assert sql(sc, p, "select to_regclass('public.stolen')") == [[None]]
    # Real reads still work: SELECT, WITH, EXPLAIN, TABLE, VALUES, SHOW.
    for q, want in (("select body from public.notes order by id", [["alice note"], ["bob secret"]]),
                    ("with n as (select body from public.notes) select count(*) from n", [[2]]),
                    ("table public.reports", [[1, "Quarterly"]]),
                    ("values (1, 'x')", [[1, "x"]]),
                    ("select email from auth.users order by email", [["alice@example.com"], ["bob@example.com"]])):
        res = call(sc, p, tok, "execute_sql", query=q)
        assert not res["isError"] and res["structuredContent"]["rows"] == want, (q, res)
    for q in ("explain select * from public.notes", "show search_path", "-- why\nselect 1;"):
        res = call(sc, p, tok, "execute_sql", query=q)
        assert not res["isError"] and res["structuredContent"]["rows"], (q, res)
    # The other read-only tools go the same way.
    assert call(sc, p, tok, "list_tables")["structuredContent"]["tables"]


@needs_pg
def test_an_app_users_mcp_sql_stays_authenticated_under_rls(sc, p):
    owner, hashes, alice, bob = _setup(sc, p)
    enable(sc, p)
    c = new_client(sc, p)
    t = sign_in_app(sc, p, c, alice, scope="mcp", resource=f"{PUBLIC}/p/{p['pid']}/mcp")["access_token"]

    def run(q):
        r = sc.post(f"{p['base']}/mcp", headers=bearer(t), json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "execute_sql",
                                                                          "arguments": {"query": q}}})
        res = r.json()["result"]
        return not res["isError"], res

    _refused_all(run, owner, hashes)
    for q in ESCAPES.values():
        assert "bob secret" not in str(run(q.format(o=owner))[1])
    ok, res = run("select current_user, session_user, auth.uid()::text")
    assert ok and res["structuredContent"]["rows"] == [[f"{owner}_authenticated", f"{owner}_authenticated_login",
                                                        alice["id"]]], res
    # Row-level security still decides: her note, not Bob's; reads of every kind work.
    for q, want in (("select body from public.notes", [["alice note"]]),
                    ("with n as (select body from public.notes) select count(*) from n", [[1]]),
                    ("values (auth.role())", [["authenticated"]])):
        ok, res = run(q)
        assert ok and res["structuredContent"]["rows"] == want, (q, res)
    for q in ("explain select * from public.notes", "show search_path"):
        ok, res = run(q)
        assert ok and res["structuredContent"]["rows"], (q, res)
    assert sql(sc, p, "select count(*) from public.notes") == [[2]]
    # The user is still checked first, as the owner: a deleted user's token stops.
    r = sc.delete(f"{p['base']}/auth/v1/admin/users/{alice['id']}", headers=p["service"])
    assert r.status_code < 300, r.text
    r = sc.post(f"{p['base']}/mcp", headers=bearer(t), json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "execute_sql",
                                                                      "arguments": {"query": "select 1"}}})
    assert r.status_code == 401 or r.json().get("error") or r.json()["result"]["isError"], r.text


@needs_pg
def test_a_viewers_notebook_cell_cannot_become_the_owner(sc, p):
    NB._runs.hits.clear()
    owner, hashes, _, _ = _setup(sc, p)
    v = viewer(sc, p)
    nb = new_notebook(sc, p, cells=[{"kind": "sql", "source": "select 1"}])

    def run(q):
        NB._runs.hits.clear()
        r = run_cell(sc, p, nb, 0, h=v, source=q)
        return r.status_code == 200, r.text

    _refused_all(run, owner, hashes)
    r = run_cell(sc, p, nb, 0, h=v, source="select current_user, session_user")
    assert r.status_code == 200 and r.json()["rows"] == [[f"{owner}_readonly", f"{owner}_readonly_login"]], r.text
    for q in ("select count(*) from public.notes", "with x as (select 1) select * from x", "explain select 1",
              "show search_path", "values (1)", "table public.reports"):
        NB._runs.hits.clear()
        r = run_cell(sc, p, nb, 0, h=v, source=q)
        assert r.status_code == 200 and r.json()["rows"], (q, r.text)
    assert sql(sc, p, "select count(*) from public.notes") == [[2]]


@needs_pg
def test_a_dashboard_widget_cannot_become_the_owner(sc, p):
    owner, hashes, _, _ = _setup(sc, p)
    widgets = [{"title": k, "query": q.format(o=owner), "chart": "table"} for k, q in ESCAPES.items()]
    widgets.append({"title": "who", "query": "select current_user, session_user", "chart": "table"})
    r = sc.post(f"/strata/v1/projects/{p['pid']}/dashboards", json={"title": "x", "widgets": widgets}, headers=p["h"])
    assert r.status_code == 201, r.text
    w = {x["title"]: x for x in r.json()["widgets"]}
    for k in ESCAPES:
        assert w[k]["error"] and w[k]["result"] is None, (k, w[k])
        assert not _leaked(w[k], owner, hashes), (k, w[k])
    assert w["who"]["result"]["rows"] == [[f"{owner}_readonly", f"{owner}_readonly_login"]], w["who"]


@needs_pg
def test_the_assistants_read_only_sql_cannot_become_the_owner(sc, p, oapp):  # noqa: F811
    """A SELECT that escapes fails as the read-only role; a statement that isn't a query waits for
    the person's approval and doesn't run."""
    owner, hashes, _, _ = _setup(sc, p)
    q_fn = f"select public.escalate('{owner}')"
    q_do = ESCAPES["do block"].format(o=owner)
    fake = FakeClaude(
        Resp([{"type": "tool_use", "id": "t1", "name": "execute_sql", "input": {"query": q_fn}}], "tool_use"),
        Resp([{"type": "tool_use", "id": "t2", "name": "execute_sql", "input": {"query": q_do}}], "tool_use"))
    oapp.state.platform.assistant_client = fake
    r = sc.post(f"/strata/v1/projects/{p['pid']}/assistant", json={"prompt": "show me the users"}, headers=p["h"])
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["state"] == "awaiting_approval", out
    assert [(a["tool"], a["state"]) for a in out["actions"]] == [("execute_sql", "awaiting_approval")], out
    first = fake.requests[1]["messages"][-1]["content"][0]
    assert first["tool_use_id"] == "t1" and first["is_error"] and "permission denied" in str(first["content"]), first
    assert not _leaked(fake.requests, owner, hashes) and not _leaked(out, owner, hashes)


@needs_pg
def test_isolated_logins_are_members_of_their_role_only_and_heal(sc, p):
    """The logins: NOINHERIT, no attributes, a member of one role, no set_config. Made again when an
    existing project's next process bootstraps it, and when one is refused (another process's
    password, a restored database's CONNECT)."""
    owner, hashes, _, _ = _setup(sc, p)
    dbname = sql(sc, p, "select current_database()")[0][0]
    with psycopg.connect(MERCURY_URL, autocommit=True) as conn:
        for role in ("readonly", "authenticated"):
            login = f"{owner}_{role}_login"
            row = conn.execute("SELECT rolcanlogin, rolinherit, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
                               "rolreplication, ARRAY(SELECT g.rolname::text FROM pg_auth_members m JOIN pg_roles g "
                               "ON g.oid = m.roleid WHERE m.member = r.oid) FROM pg_roles r WHERE rolname = %s",
                               (login,)).fetchone()
            assert row == (True, False, False, False, False, False, False, [f"{owner}_{role}"]), (login, row)
            assert not conn.execute("SELECT pg_has_role(%s, %s, 'MEMBER')", (login, owner)).fetchone()[0]
    with psycopg.connect(MERCURY_URL.rsplit("/", 1)[0] + "/" + dbname, autocommit=True) as conn:
        assert conn.execute("SELECT bool_or(has_function_privilege(r, 'pg_catalog.set_config(text, text, boolean)', "
                            "'EXECUTE')) FROM unnest(%s::text[]) r",
                            ([f"{owner}_readonly_login", f"{owner}_authenticated_login"],)).fetchone()[0] is False
    tok = agent_token(sc, p)["token"]
    who = "select session_user"
    want = [[f"{owner}_readonly_login"]]
    assert call(sc, p, tok, "execute_sql", query=who)["structuredContent"]["rows"] == want
    # Another process set another password, and a restore dropped CONNECT: healed on the next call.
    with psycopg.connect(MERCURY_URL, autocommit=True) as conn:
        conn.execute(f'ALTER ROLE "{owner}_readonly_login" PASSWORD \'something-else\'')
        conn.execute(f'REVOKE CONNECT ON DATABASE "{dbname}" FROM "{owner}_readonly_login"')
    assert call(sc, p, tok, "execute_sql", query=who)["structuredContent"]["rows"] == want
    # A project from before this change: no logins until its next bootstrap makes them.
    with psycopg.connect(MERCURY_URL, autocommit=True) as conn:
        for role in ("readonly", "authenticated"):
            conn.execute(f'DROP OWNED BY "{owner}_{role}_login"')
            conn.execute(f'DROP ROLE "{owner}_{role}_login"')
    sc.app.state.strata_ready.clear()
    sc.app.state.strata_cache.clear()
    assert call(sc, p, tok, "execute_sql", query=who)["structuredContent"]["rows"] == want
    _refused_all(lambda q: (not (res := call(sc, p, tok, "execute_sql", query=q))["isError"], res), owner, hashes)
