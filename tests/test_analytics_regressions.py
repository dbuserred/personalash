"""Regressions in Strata analytics, notebooks and dashboards: imports that keep Postgres's types,
empty strings and row cap; NaN / Infinity in results; the .sql export of a cell ending in a
comment; and from-table widgets over a money column."""
import math
from types import SimpleNamespace

import duckdb
from fastapi.testclient import TestClient

from tests.test_strata import needs_pg, project, sapp, sc, sql  # noqa: F401  (fixtures)
from tests.test_strata_db import analytics_session


def _base(p, sid):
    return f"/strata/v1/projects/{p['pid']}/analytics/{sid}"


def _imported(sc, sapp, p, ddl, table):
    sql(sc, p, ddl)
    sid = analytics_session(sc, sapp, p)
    r = sc.post(f"{_base(p, sid)}/import", json={"table": table}, headers=p["h"])
    assert r.status_code == 200, r.text
    return sid, r.json()


def _q(sc, p, sid, q):
    r = sc.post(f"{_base(p, sid)}/query", json={"query": q}, headers=p["h"])
    assert r.status_code == 200, r.text
    return r.json()


# ---- import -------------------------------------------------------------------------------------

@needs_pg
def test_import_keeps_empty_strings_distinct_from_null(sc, sapp, project):
    p = project
    sid, _ = _imported(sc, sapp, p, "create table notes (id int, body text); "
                                    "insert into notes values (1, ''), (2, null), (3, 'x')", "notes")
    out = _q(sc, p, sid, "select id, body is null as is_null from notes order by id")
    assert out["rows"] == [[1, False], [2, True], [3, False]], out["rows"]


@needs_pg
def test_import_keeps_column_types_of_an_empty_table(sc, sapp, project):
    p = project
    sid, _ = _imported(sc, sapp, p, "create table events (id bigint, at timestamptz, ok boolean, amount numeric(10,2))",
                       "events")
    out = _q(sc, p, sid, "select column_name, data_type from information_schema.columns "
                         "where table_name = 'events' order by ordinal_position")
    types = dict(out["rows"])
    assert types["id"] == "BIGINT" and types["ok"] == "BOOLEAN" and types["at"].startswith("TIMESTAMP"), types


@needs_pg
def test_import_keeps_text_columns_as_text(sc, sapp, project):
    p = project
    sid, _ = _imported(sc, sapp, p, "create table releases (version text, released text); "
                                    "insert into releases values ('1.10', '2024-01-02'), ('1.2', '2024-02-03')",
                       "releases")
    out = _q(sc, p, sid, "select version, typeof(version), typeof(released) from releases order by 1")
    assert out["rows"][0] == ["1.10", "VARCHAR", "VARCHAR"], out["rows"]


@needs_pg
def test_import_says_when_it_was_cut_at_the_row_cap(sc, sapp, project, monkeypatch):
    from control_plane.strata import analytics as A

    monkeypatch.setattr(A, "IMPORT_ROWS", 5)
    p = project
    sid, body = _imported(sc, sapp, p, "create table big (id int); insert into big select generate_series(1, 6)", "big")
    assert body.get("truncated") is True, body
    assert body["rows"] == 5 and body["row_cap"] == 5, body
    assert _q(sc, p, sid, "select count(*) from big")["rows"] == [[5]]
    # Exactly at the cap: nothing was left out, and the answer doesn't say otherwise.
    sql(sc, p, "create table five (id int); insert into five select generate_series(1, 5)")
    r = sc.post(f"{_base(p, sid)}/import", json={"table": "five"}, headers=p["h"])
    assert r.json() == {"table": "five", "rows": 5}, r.text


@needs_pg
def test_import_maps_each_postgres_type(sc, sapp, project):
    """Big integers still come back as text, timestamptz keeps its instant, all-NULL columns keep
    their type, and a value DuckDB's type can't hold (a BC date, numeric NaN) brings that column in as text."""
    p = project
    sid, body = _imported(sc, sapp, p, (
        "create table kinds (big bigint, at timestamptz, d date, t time, u uuid, j jsonb, arr int[], "
        "f float8, r real, n numeric, nothing int, wide numeric(50,2), old timestamp, olddate date, "
        "odd numeric(10,2)); "
        "set timezone = 'Asia/Kolkata'; "
        "insert into kinds values (9007199254740993, '2024-01-02 03:04:05.5+05:30', '2024-01-02', '10:11:12', "
        "'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', '{\"a\": 1}', '{1,2}', 'Infinity', 1.5, 2.25, null, 1.5, "
        "'0044-03-15 12:00:00 BC', '0044-03-15 BC', 'NaN')"), "kinds")
    assert body == {"table": "kinds", "rows": 1}, body
    out = _q(sc, p, sid, "select column_name, data_type from information_schema.columns "
                         "where table_name = 'kinds' order by ordinal_position")
    assert dict(out["rows"]) == {
        "big": "BIGINT", "at": "TIMESTAMP WITH TIME ZONE", "d": "DATE", "t": "TIME", "u": "UUID",
        "j": "VARCHAR", "arr": "VARCHAR", "f": "DOUBLE", "r": "FLOAT", "n": "DOUBLE", "nothing": "INTEGER",
        "wide": "DOUBLE", "old": "VARCHAR", "olddate": "VARCHAR", "odd": "VARCHAR"}, out["rows"]
    out = _q(sc, p, sid, "select big, epoch(\"at\"), d, j, arr, f, old, olddate, odd from kinds")
    assert out["rows"] == [["9007199254740993", 1704144845.5, "2024-01-02", '{"a": 1}', "{1,2}", "Infinity",
                            "0044-03-15 12:00:00 BC", "0044-03-15 BC", "NaN"]], out["rows"]


def test_duckdb_types_for_postgres_types():
    from control_plane.strata.analytics import duckdb_decimals, duckdb_type

    assert duckdb_type("numeric(10,2)") == "DECIMAL(10,2)" and duckdb_type("numeric(38, 0)") == "DECIMAL(38,0)"
    assert duckdb_type("numeric(39,2)") == "DOUBLE" and duckdb_type("numeric") == "DOUBLE"
    assert duckdb_type("timestamp(3) with time zone") == "TIMESTAMPTZ"
    assert duckdb_type("timestamp without time zone") == "TIMESTAMP"
    assert duckdb_type("time with time zone") == "VARCHAR" and duckdb_type("time(6) without time zone") == "TIME"
    for t in ("text", "character varying(20)", "character(3)", "citext", "json", "jsonb", "integer[]", "interval",
              "money", "mood", "bytea", "tsvector"):
        assert duckdb_type(t) == "VARCHAR", t
    assert duckdb_decimals({"a": "numeric(10,2)", "b": "numeric", "c": "text"}) == {"a": "DECIMAL(10,2)"}


# ---- NaN / Infinity -----------------------------------------------------------------------------

def test_json_safe_turns_non_finite_floats_into_text():
    from control_plane.strata.dataplane import _cell, json_safe

    assert [_cell(v) for v in (math.nan, math.inf, -math.inf, 1.5)] == ["NaN", "Infinity", "-Infinity", 1.5]
    assert json_safe({"rows": [[math.nan, 1], (math.inf, {"x": -math.inf})]}) == \
        {"rows": [["NaN", 1], ["Infinity", {"x": "-Infinity"}]]}


@needs_pg
def test_analytics_query_returning_nan_or_infinity_answers(sapp, project):
    p = project
    with TestClient(sapp, raise_server_exceptions=False) as c:
        sid = analytics_session(c, sapp, p)
        r = c.post(f"{_base(p, sid)}/query", json={"query": "select 'nan'::double as a, 'inf'::double as b"},
                   headers=p["h"])
        assert r.status_code == 200, r.status_code
        assert r.json()["rows"] == [["NaN", "Infinity"]]


@needs_pg
def test_dashboard_with_a_nan_widget_stays_viewable(sapp, project):
    p = project
    url = f"/strata/v1/projects/{p['pid']}/dashboards"
    with TestClient(sapp, raise_server_exceptions=False) as c:
        sql(c, p, "create table m (v float8); insert into m values ('NaN'), (1)")
        r = c.post(f"{url}:from-query", json={"title": "avg", "query": "select avg(v) as v from m"}, headers=p["h"])
        create_status = r.status_code
        lst = c.get(url, headers=p["h"]).json()["items"]
        r = c.get(f"{url}/{lst[0]['id']}", headers=p["h"])
        assert (create_status, r.status_code) == (201, 200)
        assert r.json()["widgets"][0]["result"]["rows"] == [["NaN"]]


def test_a_stored_nan_result_is_readable():
    """Results saved before NaN was kept as text still hold one: reading them doesn't fail."""
    import json

    from control_plane.strata.dashboards import widget_view
    from control_plane.strata.notebooks import cell_view

    res = {"columns": ["v"], "types": ["float8"], "rows": [[math.nan], [math.inf]], "truncated": False}
    w = SimpleNamespace(id="w", title="t", query="q", chart="table", x=None, y=None, group_by=None, position=0,
                        options={}, refreshed_at=None, duration_ms=None, error=None, result=res)
    c = SimpleNamespace(id="c", kind="sql", source="select 1", options={}, position=0, output=res, output_at=None,
                        output_ms=None, output_error=None)
    for view in (widget_view(w), cell_view(c)):
        json.dumps(view, allow_nan=False)


@needs_pg
def test_notebook_with_a_nan_result_stays_openable(sapp, project):
    p = project
    url = f"/strata/v1/projects/{p['pid']}/notebooks"
    with TestClient(sapp, raise_server_exceptions=False) as c:
        nb = c.post(url, json={"title": "n", "cells": [{"kind": "sql", "source": "select 'NaN'::float8 as v"}]},
                    headers=p["h"]).json()
        run = c.post(f"{url}/{nb['id']}/cells/{nb['cells'][0]['id']}:run", json={}, headers=p["h"])
        got = c.get(f"{url}/{nb['id']}", headers=p["h"])
        assert (run.status_code, got.status_code) == (200, 200)


# ---- notebooks' .sql export ---------------------------------------------------------------------

def test_sql_export_terminates_a_cell_that_ends_in_a_comment(monkeypatch):
    from control_plane.strata import notebooks as NB

    cells = [SimpleNamespace(kind="sql", source="select 1 as a -- the first", options={}),
             SimpleNamespace(kind="sql", source="select 2 as b", options={}),
             SimpleNamespace(kind="sql", source="select 3 as c -- done;", options={}),
             SimpleNamespace(kind="sql", source="select 4 as d;", options={})]
    monkeypatch.setattr(NB, "_cells", lambda db, nb_id: cells)
    script = NB.to_sql(None, SimpleNamespace(id="nb", title="T", params=[]))
    con = duckdb.connect()
    stmts = con.extract_statements(script)
    assert len(stmts) == 4, script
    assert "select 2 as b;\n" in script and "select 4 as d;\n" in script


# ---- dashboards from a table --------------------------------------------------------------------

@needs_pg
def test_from_table_widgets_for_a_money_column_run(sc, project):
    p = project
    sql(sc, p, "create table invoices (total money, n int); "
               "insert into invoices select (g * 1.5)::numeric::money, g from generate_series(1, 30) g")
    r = sc.post(f"/strata/v1/projects/{p['pid']}/dashboards:from-table", json={"table": "invoices"}, headers=p["h"])
    assert r.status_code == 201, r.text
    errs = {w["title"]: w["error"] for w in r.json()["widgets"] if w["error"]}
    assert not errs, errs
