"""Regressions in the Database pages, the SQL editor, the table editor and the terminal.

The SQL editor's results (whole results with infinity or BC dates, arrays' elements, intervals,
VACUUM), the function, index, trigger and schema-visualizer pages on partitioned tables and
overloads, the Migrations page (preview branches, a database in another time zone), the REST API
under names with spaces or non-ASCII letters, a bigint key beyond 2^53 in the table editor, and the
terminal's CSV / JSON output, rest paths, help, script line numbers and Tab completion.
"""
import hashlib
import json
import re
import subprocess
import time
from pathlib import Path

from control_plane import clock
from control_plane.strata.terminal import session as S
from control_plane.strata.terminal import text as TX
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401
from tests.test_strata_dbadmin import api, as_superuser, ok
from tests.test_strata_github import MIG1, MIG2, World, c, gapp, gh, mig  # noqa: F401
from tests.test_strata_terminal import _limits, proj, tapp, tc, term  # noqa: F401

APP_JS = Path(__file__).resolve().parents[1] / "control_plane/strata/static/app.js"


def q(sc, p, query):
    return sc.post(f"{p['base']}/pg/v1/query", json={"query": query}, headers=p["service"])


# ---- the SQL editor's results ---------------------------------------------------------------------

@needs_pg
def test_sql_editor_infinity_timestamp(sc, project):
    r = q(sc, project, "select 'infinity'::timestamptz as t, '-infinity'::date as d")
    assert r.status_code == 200, r.text
    assert r.json()["rows"] == [["infinity", "-infinity"]]


@needs_pg
def test_sql_editor_bc_date(sc, project):
    r = q(sc, project, "select '0044-03-15 BC'::date as d")
    assert r.status_code == 200, r.text
    assert r.json()["rows"] == [["0044-03-15 BC"]]


@needs_pg
def test_sql_editor_numeric_array_keeps_text(sc, project):
    r = q(sc, project, "select array[1.10, 2.50]::numeric[] as a, array[9007199254740993]::bigint[] as b")
    assert r.status_code == 200, r.text
    assert r.json()["rows"] == [[["1.10", "2.50"], ["9007199254740993"]]]


@needs_pg
def test_sql_editor_bytea_array(sc, project):
    r = q(sc, project, "select array['\\xff00'::bytea] as a")
    assert r.status_code == 200, r.text
    assert r.json()["rows"] == [[["\\xff00"]]]


@needs_pg
def test_sql_editor_nan_float_array(sc, project):
    r = q(sc, project, "select array['NaN'::float8, 'Infinity'::float8] as a")
    assert r.status_code == 200, r.text
    assert r.json()["rows"] == [[["NaN", "Infinity"]]]


@needs_pg
def test_sql_editor_interval_month(sc, project):
    r = q(sc, project, "select interval '1 mon' as i")
    assert r.status_code == 200, r.text
    assert r.json()["rows"][0][0] in ("1 mon", "P1M", "1 month"), r.json()
    r = q(sc, project, "select array[interval '1 mon 2 days', interval '03:00'] as a")
    assert r.status_code == 200, r.text
    assert r.json()["rows"] == [[["1 mon 2 days", "03:00:00"]]]


@needs_pg
def test_sql_editor_timestamptz_render(sc, project):
    r = q(sc, project, "select '2024-01-02 03:04:05+00'::timestamptz as t, 'x'::\"char\" as c, "
                       "'{\"a\": 1.10, \"b\": [1, 2]}'::jsonb as j")
    assert r.status_code == 200, r.text
    t, ch, j = r.json()["rows"][0]
    assert t.startswith("2024-01-02") and ch == "x"
    assert j == {"a": 1.1, "b": [1, 2]}  # a json document's numbers stay numbers


@needs_pg
def test_sql_editor_vacuum(sc, project):
    p = project
    sql(sc, p, "create table v (id int)")
    r = q(sc, p, "vacuum analyze v")
    assert r.status_code == 200, r.text
    r = q(sc, p, "create index concurrently v_id on v (id);")
    assert r.status_code == 200, r.text
    assert sql(sc, p, "select count(*) from pg_indexes where indexname = 'v_id'")["rows"] == [[1]]
    # several statements run in one transaction: refused, saying why and what to do
    r = q(sc, p, "insert into v values (1); vacuum v")
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert "transaction" in err["message"] and "on its own" in err["next_step"], err
    assert sql(sc, p, "select count(*) from v")["rows"] == [[0]]  # the insert was rolled back


# ---- the Database pages -----------------------------------------------------------------------------

@needs_pg
def test_security_definer_function_detail_round_trip(sc, project):
    p = project
    body = {"schema": "public", "name": "secret_count", "args": [], "returns": "bigint", "language": "sql",
            "body": "select 1::bigint", "volatility": "stable", "security_definer": True, "search_path": ["public"]}
    ok(api(sc, p, "POST", "/functions", json=body))
    fns = ok(api(sc, p, "GET", "/functions?schema=public"))["functions"]
    f = next(x for x in fns if x["name"] == "secret_count")
    d = ok(api(sc, p, "GET", f"/functions/{f['oid']}"))
    assert d["search_path"] == ["public"], d["search_path"]
    # re-save the form as loaded
    again = {"schema": d["schema"], "name": d["name"], "args": d["args"], "returns": d["returns"],
             "language": d["language"], "body": "select 2::bigint", "volatility": d["volatility"],
             "security_definer": d["security_definer"], "search_path": d["search_path"], "replace": True}
    r = api(sc, p, "POST", "/functions", json=again)
    assert r.status_code == 200, (d["search_path"], r.text)
    # pg_temp is still last on the saved function
    assert sql(sc, p, "select proconfig from pg_proc where proname = 'secret_count'")["rows"] == \
        [[["search_path=public, pg_temp"]]]


@needs_pg
def test_index_on_partitioned_table_default(sc, project):
    p = project
    sql(sc, p, "create table events (id bigint, at date not null) partition by range (at); "
               "create table events_2024 partition of events for values from ('2024-01-01') to ('2025-01-01')")
    r = api(sc, p, "POST", "/indexes", json={"schema": "public", "table": "events", "columns": ["at"]})
    assert r.status_code == 200, r.text
    assert "CONCURRENTLY" not in r.json()["sql"]
    idx = next(i for i in ok(api(sc, p, "GET", "/indexes?schema=public"))["indexes"] if i["table"] == "events")
    r = api(sc, p, "POST", "/indexes:drop", json={"oid": idx["oid"]})
    assert r.status_code == 200, r.text


@needs_pg
def test_graph_composite_and_cross_schema_fk(sc, project):
    p = project
    sql(sc, p, """create schema app;
        create table app.orgs (id int primary key);
        create table pairs (a int, b int, primary key (a, b));
        create table refs (id int primary key, a int, b int, org_id int references app.orgs(id),
                           foreign key (a, b) references pairs (a, b))""")
    g = ok(api(sc, p, "GET", "/graph?schema=public"))
    t = {x["name"]: x for x in g["tables"]}
    cols = {c["name"]: c for c in t["pairs"]["columns"]}
    assert cols["a"]["pk"] and cols["b"]["pk"]
    fks = {f["name"]: f for f in g["foreign_keys"]}
    assert any(f["to_schema"] == "app" for f in fks.values())
    assert any(f["columns"] == ["a", "b"] and f["to_columns"] == ["a", "b"] for f in fks.values())
    ga = ok(api(sc, p, "GET", "/graph?schema=app"))
    assert [x["name"] for x in ga["tables"]] == ["orgs"]


@needs_pg
def test_function_edit_changing_arg_type_replaces_not_overloads(sc, project):
    p = project
    body = {"schema": "public", "name": "add_one", "args": [{"name": "x", "type": "integer"}], "returns": "integer",
            "language": "sql", "body": "select x + 1", "volatility": "immutable"}
    ok(api(sc, p, "POST", "/functions", json=body))
    ok(api(sc, p, "POST", "/functions", json={**body, "args": [{"name": "x", "type": "bigint"}],
                                               "returns": "bigint", "replace": True}))
    fns = [f for f in ok(api(sc, p, "GET", "/functions?schema=public"))["functions"] if f["name"] == "add_one"]
    assert len(fns) == 1, fns
    assert fns[0]["arguments"] == "x bigint" and fns[0]["returns"] == "bigint"
    # the Edit form names the function it was opened on; renaming an argument replaces it too
    r = api(sc, p, "POST", "/functions", json={**body, "args": [{"name": "y", "type": "bigint"}], "body": "select y + 1",
                                               "returns": "bigint", "replace": True, "oid": fns[0]["oid"]})
    assert r.status_code == 200, r.text
    fns = [f for f in ok(api(sc, p, "GET", "/functions?schema=public"))["functions"] if f["name"] == "add_one"]
    assert [f["arguments"] for f in fns] == ["y bigint"], fns
    # a new function (not an edit) next to an existing one is an overload, as before
    ok(api(sc, p, "POST", "/functions", json={**body, "args": [{"name": "s", "type": "text"}], "returns": "text",
                                               "body": "select s"}))
    fns = [f for f in ok(api(sc, p, "GET", "/functions?schema=public"))["functions"] if f["name"] == "add_one"]
    assert len(fns) == 2, fns


@needs_pg
def test_duplicate_index_flag_ignores_collation(sc, project):
    p = project
    sql(sc, p, 'create table people (id int primary key, name text); '
               'create index people_name_c on people (name collate "C"); create index people_name on people (name)')
    idx = {i["name"]: i for i in ok(api(sc, p, "GET", "/indexes?schema=public"))["indexes"]}
    assert idx["people_name"]["duplicate_of"] == [], idx["people_name"]


@needs_pg
def test_duplicate_index_flag_ignores_desc(sc, project):
    p = project
    sql(sc, p, 'create table ev (id int primary key, a int, b int); '
               'create index ev_ab on ev (a, b); create index ev_a_bdesc on ev (a, b desc); '
               'create index ev_ab_again on ev (a, b)')
    idx = {i["name"]: i for i in ok(api(sc, p, "GET", "/indexes?schema=public"))["indexes"]}
    assert idx["ev_ab"]["duplicate_of"] == ["ev_ab_again"], idx["ev_ab"]


@needs_pg
def test_triggers_on_partitioned_table_listed_once(sc, project):
    p = project
    sql(sc, p, """create table m (id int, at date) partition by range (at);
        create table m_2024 partition of m for values from ('2024-01-01') to ('2025-01-01');
        create function touch() returns trigger language plpgsql as $$ begin return new; end $$;
        create trigger m_touch before insert on m for each row execute function touch()""")
    trg = [t for t in ok(api(sc, p, "GET", "/triggers?schema=public"))["triggers"] if t["name"] == "m_touch"]
    assert len(trg) == 1, trg
    assert trg[0]["table"] == "m"


@needs_pg
def test_graph_partitioned(sc, project):
    p = project
    sql(sc, p, """create table parent (id int primary key);
        create table m (id int, at date, parent_id int references parent(id)) partition by range (at);
        create table m_2024 partition of m for values from ('2024-01-01') to ('2025-01-01');
        create table m_2025 partition of m for values from ('2025-01-01') to ('2026-01-01')""")
    g = ok(api(sc, p, "GET", "/graph?schema=public"))
    assert len(g["foreign_keys"]) == 1, g["foreign_keys"]
    assert sorted(t["name"] for t in g["tables"]) == ["m", "parent"]


@needs_pg
def test_policy_round_trip_and_mixed_case(sc, project):
    p = project
    sql(sc, p, 'create schema "App"; create table "App"."Orders" (id int primary key, "UserId" uuid, status text, '
               'tags text[]); create table "App"."Lines" (id int primary key, order_id int references "App"."Orders"(id))')
    body = {"schema": "App", "table": "Orders", "name": "Own rows", "command": "ALL", "roles": ["authenticated"],
            "using": "(select auth.uid()) = \"UserId\" and status = 'active' and 'x' = any(tags)",
            "check": "(select auth.uid()) = \"UserId\""}
    ok(api(sc, p, "POST", "/policies", json=body))
    pol = ok(api(sc, p, "GET", "/policies?schema=App"))
    t = next(x for x in pol["tables"] if x["table"] == "Orders")
    pp = t["policies"][0]
    again = {"schema": "App", "table": "Orders", "name": pp["name"], "command": pp["command"], "roles": pp["roles"],
             "using": pp["using"], "check": pp["check"], "permissive": pp["permissive"], "replace": pp["name"]}
    ok(api(sc, p, "POST", "/policies", json=again))
    ok(api(sc, p, "POST", "/indexes", json={"schema": "App", "table": "Orders", "columns": ["UserId"],
                                             "where": "status = 'active'"}))
    idx = ok(api(sc, p, "GET", "/indexes?schema=App"))["indexes"]
    assert any("WHERE (status = 'active'::text)" in i["definition"] for i in idx), idx
    g = ok(api(sc, p, "GET", "/graph?schema=App"))
    assert [(f["from"], f["to"]) for f in g["foreign_keys"]] == [("Lines", "Orders")]
    ok(api(sc, p, "POST", "/types", json={"schema": "App", "name": "mood", "values": ["it's ok", "Ünïcode"]}))
    ty = ok(api(sc, p, "GET", "/types?schema=App"))["types"][0]
    ok(api(sc, p, "POST", "/types:add-value", json={"oid": ty["oid"], "value": "new", "before": "Ünïcode"}))
    ty = ok(api(sc, p, "GET", "/types?schema=App"))["types"][0]
    assert ty["values"] == ["it's ok", "new", "Ünïcode"], ty


# ---- the Migrations page ----------------------------------------------------------------------------

@needs_pg
def test_migrations_history_order_with_db_timezone(sc, project):
    """The database answers in its own time zone; entries are ordered by time, not by text."""
    p = project
    dbname = sql(sc, p, "select current_database()")["rows"][0][0]
    sql(sc, p, f'alter database "{dbname}" set timezone = \'Asia/Tokyo\'')
    ok(api(sc, p, "POST", "/types", json={"name": "colour", "values": ["red"]}))   # db entry (older)
    run(sc.app, 3)
    ok(api(sc, p, "POST", "/roles", json={"name": "staff"}))            # audit-only entry (newer)
    h = ok(api(sc, p, "GET", "/migrations"))["entries"]
    names = [e["name"] for e in h]
    i_role = names.index("strata.dbadmin.role.create")
    i_enum = next(i for i, e in enumerate(h) if e["sql"] and "colour" in e["sql"])
    assert i_role < i_enum, [(e["name"], e["at"]) for e in h]
    assert all(e["at"].endswith("+00:00") for e in h), [e["at"] for e in h]


@needs_pg
def test_migrations_history_order_with_db_timezone_db_entry_newer(sc, project):
    p = project
    su = as_superuser(p, sc)
    dbname = su.info.dbname
    su.execute(f'alter database "{dbname}" set timezone = \'Asia/Tokyo\'')
    su.close()
    # The project's setup moved the control plane's clock ahead; the database's isn't. Back to now,
    # so the audit-only entry below is older than the database's entry made a second later.
    clock.reset()
    ok(api(sc, p, "POST", "/roles", json={"name": "staff"}))            # audit-only entry (older)
    time.sleep(1.1)
    ok(api(sc, p, "POST", "/types", json={"name": "colour", "values": ["red"]}))   # db entry (newer)
    h = ok(api(sc, p, "GET", "/migrations"))["entries"]
    names = [e["name"] for e in h]
    i_role = names.index("strata.dbadmin.role.create")
    i_enum = next(i for i, e in enumerate(h) if e["sql"] and "colour" in e["sql"])
    assert i_enum < i_role, [(e["name"], e["at"]) for e in h]


@needs_pg
def test_preview_branch_migrations_dont_show_as_applied_to_main(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    w.push(mig(MIG1))
    run(gapp)
    w.pr(7, mig(MIG1, MIG2, seed="insert into orders (total) values (5);"))
    run(gapp)
    sha2 = hashlib.sha256(MIG2.encode()).hexdigest()
    seed_sha = hashlib.sha256(b"insert into orders (total) values (5);").hexdigest()
    h = c.get(f"/strata/v1/projects/{w.pid}/dbadmin/migrations", headers=w.h).json()["entries"]
    # MIG2 (and seed.sql) only ran on the preview branch pr-7: main's history must not list them as applied.
    assert not [e for e in h if e["sha256"] == sha2], h
    assert not [e for e in h if e["sha256"] == seed_sha], h
    # merge: MIG2 applied to main once -> listed once
    w.push(mig(MIG1, MIG2))
    run(gapp)
    h = c.get(f"/strata/v1/projects/{w.pid}/dbadmin/migrations", headers=w.h).json()["entries"]
    assert len([e for e in h if e["sha256"] == sha2]) == 1, [(e["name"], e["source"], e["audited"]) for e in h]


# ---- the table editor (REST API) --------------------------------------------------------------------

@needs_pg
def test_table_editor_browses_table_with_non_ascii_or_spaced_names(sc, project):
    p = project
    sql(sc, p, 'create table "order items" (id int primary key, "unit price" numeric); '
               'insert into "order items" values (1, 2.5); '
               'create table café (id int primary key, nom text); insert into café values (1, \'x\')')
    names = [t["name"] for t in sc.get(f"{p['base']}/pg/v1/tables", headers=p["service"]).json()["tables"]]
    assert "order items" in names and "café" in names
    # the table editor's own request (app.js loadRows): select=*&limit=50&offset=0&order=<pk>.asc
    for t in ("order items", "café"):
        r = sc.get(f"{p['base']}/rest/v1/{t}", params={"select": "*", "limit": 50, "offset": 0, "order": "id.asc"},
                   headers={**p["service"], "Prefer": "count=exact"})
        assert r.status_code == 200, (t, r.text)
    # filters, edits and deletes by such columns too
    base = f"{p['base']}/rest/v1/order items"
    r = sc.patch(base, params={"unit price": "eq.2.5"}, json={"unit price": 3},
                 headers={**p["service"], "Prefer": "return=representation"})
    assert r.status_code == 200 and r.json() == [{"id": 1, "unit price": 3}], r.text
    r = sc.delete(f"{p['base']}/rest/v1/café", params={"nom": "eq.x"}, headers=p["service"])
    assert r.status_code == 204, r.text
    # a name that isn't there is still refused, and a quote can't end the identifier
    r = sc.get(f"{p['base']}/rest/v1/" + 'x" ; drop table "order items', headers=p["service"])
    assert r.status_code == 404, r.text
    r = sc.get(f"{p['base']}/rest/v1/order items", params={'id" desc; --': "eq.1"}, headers=p["service"])
    assert r.status_code == 422, r.text
    assert sql(sc, p, "select count(*) from \"order items\"")["rows"] == [[1]]


def _exact_rows_js() -> str:
    """The table editor's parser for REST rows (app.js exactRows)."""
    return re.search(r"\n  function exactRows\(text\) \{.*?\n  \}\n", APP_JS.read_text(), re.S).group(0)


@needs_pg
def test_table_editor_edit_of_bigint_pk_beyond_2_53_hits_the_right_row(sc, project):
    p = project
    sql(sc, p, "create table big (id bigint primary key, v text, doc jsonb); "
               "insert into big values (9007199254740992, 'a', '{\"n\": 1}'), (9007199254740993, 'b', null)")
    r = sc.get(f"{p['base']}/rest/v1/big", params={"select": "*", "order": "id.asc"}, headers=p["service"])
    # What the dashboard does: parse the body as the table editor does (exactRows), then
    # pkFilter -> 'id=eq.' + String(row.id)
    js = (_exact_rows_js() + "const rows = exactRows(require('fs').readFileSync(0, 'utf8'));"
          "console.log(JSON.stringify({filters: rows.map(r => 'id=eq.' + encodeURIComponent(String(r.id))),"
          " doc: rows[0].doc}));")
    parsed = json.loads(subprocess.run(["node", "-e", js], input=r.text, capture_output=True, text=True,
                                       check=True).stdout)
    filters = parsed["filters"]
    assert parsed["doc"] == {"n": 1}  # a json column's numbers stay numbers
    # edit row 'b' (the second one)
    u = sc.patch(f"{p['base']}/rest/v1/big?{filters[1]}", json={"v": "edited"},
                 headers={**p["service"], "Prefer": "return=representation"})
    assert u.status_code == 200, u.text
    rows = sql(sc, p, "select id::text, v from big order by id")["rows"]
    assert rows == [["9007199254740992", "a"], ["9007199254740993", "edited"]], rows


def test_table_editor_parses_rows_exactly():
    cases = ['[{"id":9007199254740993,"v":"x\\"9007199254740993\\\\"}]', '[{"id":-9007199254740993,"n":12}]',
             '[{"a":[9007199254740993],"j":{"k":9007199254740993},"f":1.5e300,"s":"[{\\"x\\":1}]"}]', '[]']
    js = (_exact_rows_js() + "const cs = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
          "console.log(JSON.stringify(cs.map(exactRows)));")
    out = json.loads(subprocess.run(["node", "-e", js], input=json.dumps(cases), capture_output=True, text=True,
                                    check=True).stdout)
    assert out[0] == [{"id": "9007199254740993", "v": 'x"9007199254740993\\'}]
    assert out[1] == [{"id": "-9007199254740993", "n": 12}]
    assert out[2][0]["f"] == 1.5e300 and out[2][0]["s"] == '[{"x":1}]'
    assert out[3] == []


# ---- the terminal ------------------------------------------------------------------------------------

def test_terminal_csv_booleans_like_table():
    assert TX.as_csv(["b"], [[True]]) == "b\nt"


def test_terminal_csv_unicode_arrays():
    assert TX.as_csv(["a"], [[["café"]]]) == 'a\n"[""café""]"'


def test_terminal_json_duplicate_columns():
    out = json.loads(TX.as_json(["id", "id"], [[1, 2]]))
    assert out != [{"id": 2}], out
    assert out == [{"id": 1, "id_2": 2}]
    assert json.loads(TX.as_json(["a", "a", "a_2"], [[1, 2, 3]])) == [{"a": 1, "a_3": 2, "a_2": 3}]


def test_script_error_line_number_counts_continuations():
    body = "sql select \\\n  1\nsql select bogus\n"
    lines = list(enumerate(S._lines(body), 1))
    # the failing line is physical line 3 in the editor
    assert lines[-1][0] == 3, lines
    assert lines[0] == (1, "sql select    1") and lines[1] == (2, "")
    assert list(S._lines("echo a \\\nb \\\nc")) == ["echo a  b  c", "", ""]


def test_terminal_rest_paths():
    good = ["/cities?name=eq.Zürich", '/cities?name=in.("a,b")', "/todos?select=*", "/café?id=eq.1"]
    bad = ["todos", "/../auth/v1/admin/users", "/a//b", "/a%2e%2e/b", "/x\\y", "/a?b=\x00", "/a?b=c "]
    assert [p for p in good if not S._rest_path_ok(p)] == []
    assert [p for p in bad if S._rest_path_ok(p)] == []


@needs_pg
def test_terminal_rest_unicode_filter(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    assert term(tc, pid, h, "sql create table cities (id int primary key, name text)")["ok"]
    assert term(tc, pid, h, "sql insert into cities values (1, 'Zürich')")["ok"]
    j = term(tc, pid, h, "rest get /cities?name=eq.Zürich")
    assert j["ok"] and "Zürich" in j["text"], j["text"]


@needs_pg
def test_terminal_rest_quoted_in_filter(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    assert term(tc, pid, h, "sql create table cities (id int primary key, name text)")["ok"]
    assert term(tc, pid, h, "sql insert into cities values (1, 'a,b')")["ok"]
    j = term(tc, pid, h, 'rest get /cities?name=in.("a,b")')
    assert j["ok"] and "a,b" in j["text"], j["text"]
    j = term(tc, pid, h, "rest get /../auth/v1/admin/users")
    assert not j["ok"] and "under the REST API" in j["text"], j["text"]


@needs_pg
def test_terminal_sql_csv_bool(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    j = term(tc, pid, h, "sql select true as b, null::int as n --csv")
    assert j["text"] == "b,n\nt,", j["text"]


@needs_pg
def test_terminal_sql_infinity(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    j = term(tc, pid, h, "sql select 'infinity'::date as d")
    assert j["ok"], j["text"]
    assert "infinity" in j["text"]


@needs_pg
def test_terminal_sql_trailing_comment(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    j = term(tc, pid, h, "sql select 1 as one -- my note")
    assert j["ok"] and "one" in j["text"], j["text"]
    j = term(tc, pid, h, "sql select 1 as one; -- done")
    assert j["ok"] and "one" in j["text"], j["text"]


@needs_pg
def test_terminal_history_and_help(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    term(tc, pid, h, "echo hi")
    j = term(tc, pid, h, "history 5")
    assert "echo hi" in j["text"], j["text"]
    for cmd in ["tables", "describe", "env", "echo", "sleep", "clear", "var", "run", "keys", "functions", "tdmcp"]:
        j = term(tc, pid, h, f"help {cmd}")
        assert j["ok"], (cmd, j["text"])
    assert "describe <table>" in term(tc, pid, h, "help describe")["text"]


def test_terminal_tab_completion_lists_every_command():
    app_js = APP_JS.read_text()
    local = set(re.findall(r"'([a-z\\]+)'", re.search(r"const LOCAL_COMMANDS = \[(.*?)\];", app_js).group(1)))
    from control_plane.strata.terminal.session import COMMANDS
    missing = [c for c in COMMANDS if c not in local and c not in ("\\x", "exit")]
    assert not missing, missing
