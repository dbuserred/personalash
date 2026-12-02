"""Strata notebooks: CRUD with optimistic concurrency, limits, viewer and editor rights, {{name}}
parameters bound (never interpolated), SQL and Analytics cell runs through the existing paths,
capped saved outputs, .ipynb and .sql export and a checked .ipynb import, safe Markdown, the IAM
catalog, and isolation between projects. Tests that run SQL need a real Postgres engine
(CP_TEST_MERCURY_URL) and skip without it."""
import json
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select

from control_plane import errors
from control_plane.strata import notebooks as NB
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401  (fixtures)

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / "control_plane/strata/static/notebooks.js"


def base(p):
    return f"/strata/v1/projects/{p['pid']}/notebooks"


def new(sc, p, **body):
    body = {"title": "Orders", **body}
    r = sc.post(base(p), json=body, headers=p["h"])
    assert r.status_code == 201, r.text
    return r.json()


def viewer(sc, p):
    si = sc.post(f"/v1/projects/{p['pid']}/service-identities", headers=p["h"],
                 json={"name": f"viewer-{uuid.uuid4().hex[:6]}", "role": "viewer"})
    assert si.status_code in (200, 201), si.text
    return {"Authorization": f"Bearer {si.json()['token']}"}


def run_cell(sc, p, nb, i=0, h=None, **body):
    cid = nb["cells"][i]["id"]
    return sc.post(f"{base(p)}/{nb['id']}/cells/{cid}:run", json=body, headers=h or p["h"])


def audits(sapp, action):
    from control_plane.models import AuditEvent

    with sapp.state.platform.sessions() as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.action == action)))


@pytest.fixture(autouse=True)
def _fresh_limits():
    NB._runs.hits.clear()
    yield
    NB._runs.hits.clear()


# ---- parameters: bound, never interpolated (no engine needed) --------------------------------------

DEFS = [{"name": "city", "type": "text", "default": "Paris"}, {"name": "n", "type": "number", "default": "5"},
        {"name": "day", "type": "date", "default": None}]


def test_placeholders_become_the_engines_own_markers_and_values_travel_separately():
    sql, params = NB.bind("select * from t where city = {{city}} and n > {{ n }} or city2 = {{city}}", "sql", DEFS, {})
    assert sql == "select * from t where city = $1 and n > $2 or city2 = $1" and params == ["Paris", "5"]
    sql, params = NB.bind("select * from t where city = {{city}} or c2 = {{city}}", "teradata", DEFS, {"city": "Oslo"})
    assert sql == "select * from t where city = ? or c2 = ?" and params == ["Oslo", "Oslo"]
    sql, params = NB.bind("select {{n}} + 1", "analytics", DEFS, {"n": "2.5"})
    assert sql == "select $1 + 1" and params == [2.5]
    # Without placeholders, the SQL runs exactly as written (no parameters at all).
    assert NB.bind("select '{{city}}', $1 from t", "sql", DEFS, {}) == ("select '{{city}}', $1 from t", None)
    # Comments keep their text; quotes, identifiers and dollar bodies can't hold a parameter.
    sql, params = NB.bind("-- by {{city}}\nselect {{city}} /* {{n}} */", "sql", DEFS, {})
    assert sql == "-- by {{city}}\nselect $1 /* {{n}} */" and params == ["Paris"]
    for bad in ("select '{{city}}', {{n}}", 'select "{{city}}", {{n}}', "select $$ {{city}} $$, {{n}}",
                "select E'\\'{{city}}', {{n}}"):
        with pytest.raises(errors.InvalidRequest, match="inside quotes"):
            NB.bind(bad, "sql", DEFS, {})
    with pytest.raises(errors.InvalidRequest, match="mixes"):
        NB.bind("select $1, {{n}}", "sql", DEFS, {})
    with pytest.raises(errors.InvalidRequest, match="mixes"):
        NB.bind("select ?, {{n}}", "teradata", DEFS, {})
    assert NB.bind("select data ? 'k', {{n}} from t", "sql", DEFS, {})[0] == "select data ? 'k', $1 from t"  # jsonb ?
    with pytest.raises(errors.InvalidRequest, match="isn't a parameter"):
        NB.bind("select {{nope}}", "sql", DEFS, {})
    with pytest.raises(errors.InvalidRequest, match="has no value"):
        NB.bind("select {{day}}", "sql", DEFS, {})
    with pytest.raises(errors.InvalidRequest, match="must be a number"):
        NB.bind("select {{n}}", "sql", DEFS, {"n": "1 or 1=1"})
    with pytest.raises(errors.InvalidRequest, match="must be a date"):
        NB.bind("select {{day}}", "sql", DEFS, {"day": "2026-02-30"})
    # An injection attempt in a value is a value: the SQL text is unchanged by it.
    evil = "x'); drop table orders; --"
    sql, params = NB.bind("select * from orders where city = {{city}}", "sql", DEFS, {"city": evil})
    assert sql == "select * from orders where city = $1" and params == [evil] and "drop" not in sql
    assert NB.placeholders("select {{a}}, '{{b}}', {{a}} -- {{c}}") == ["a"]


def test_saved_outputs_are_capped_in_rows_and_bytes():
    out = NB.saved({"columns": ["n"], "types": ["int4"], "rows": [[i] for i in range(5000)], "row_count": 1000,
                    "truncated": False})
    assert len(out["rows"]) == NB.SAVED_ROWS == 100 and out["truncated"] and out["row_count"] == 1000
    out = NB.saved({"columns": ["v"], "types": ["text"], "rows": [["x" * 60_000] for _ in range(50)], "row_count": 50})
    assert len(json.dumps(out)) <= NB.SAVED_BYTES and out["truncated"] and 0 < out["saved_rows"] < 5
    small = NB.saved({"columns": ["n"], "types": ["int4"], "rows": [[1]], "row_count": 1})
    assert small["rows"] == [[1]] and not small["truncated"] and small["saved_rows"] == 1


def test_saved_outputs_count_column_names_and_types():
    huge = {"columns": [f"c{i}_" + "x" * 1000 for i in range(2000)], "types": ["t" * 1000] * 2000,
            "rows": [[i] * 2000 for i in range(100)], "row_count": 100, "command": "SELECT " + "y" * 10_000}
    out = NB.saved(huge)
    assert len(json.dumps(out)) <= NB.SAVED_BYTES and out["truncated"] and out["columns_truncated"]
    assert 0 < len(out["columns"]) <= 1000 and all(len(c) <= 63 for c in out["columns"] + out["types"])
    assert all(len(r) == len(out["columns"]) for r in out["rows"])
    # A header that alone would fill the cap keeps no rows.
    from control_plane.strata.dashboards import bound

    tiny = bound(huge, NB.SAVED_ROWS, 4096)
    assert len(json.dumps(tiny)) <= 4096 and tiny["rows"] == [] and tiny["truncated"] and tiny["columns_truncated"]


def test_every_notebook_check_and_tool_is_in_the_iam_catalog():
    from control_plane.iam import catalog as C

    assert C.for_check("notebook.read").iam == "strata:GetNotebook"
    assert C.for_check("notebook.write").iam == "strata:ManageNotebooks"
    assert C.for_check("notebook.run").iam == "strata:RunNotebook"
    assert C.for_check("notebook.read").level == "viewer" and C.for_check("notebook.write").level == "editor"
    assert C.for_check("notebook.run").level == "viewer"
    assert C.for_tool("list_notebooks").iam == C.for_tool("get_notebook").iam == "strata:GetNotebook"
    # The engines' own actions still decide each cell (parity with the pages they stand for).
    for check in ("data.query", "credentials.reveal", "ec.teradata.query", "ec.teradata.statement"):
        assert C.for_check(check) is not None
    doc = (ROOT / "docs/iam-actions.md").read_text()
    assert "strata:RunNotebook" in doc and "strata:ManageNotebooks" in doc and "strata:GetNotebook" in doc


def test_every_tm_nb_row_names_tests_that_exist():
    import re

    doc = (ROOT / "docs" / "threat-model.md").read_text()
    rows = [ln for ln in doc.splitlines() if ln.startswith("| TM-NB-")]
    assert [r.split(" | ")[0][2:] for r in rows] == [f"TM-NB-{i}" for i in range(1, len(rows) + 1)]
    assert len(rows) >= 5
    here = set(re.findall(r"^def (test_\w+)", Path(__file__).read_text(), re.M))
    for r in rows:
        named = re.findall(r"`(test_\w+)`", r)
        assert named and all(n in here for n in named), r[:12]


# ---- notebooks: CRUD, versions, limits, rights (no engine needed) ----------------------------------

def test_create_list_rename_duplicate_and_delete(sc, project):
    p = project
    assert sc.get(base(p), headers=p["h"]).json()["items"] == []
    nb = new(sc, p, params=[{"name": "city", "default": "Paris"}],
             cells=[{"kind": "markdown", "source": "# Orders"}, {"kind": "sql", "source": "select {{city}} as c",
                                                                "options": {"chart": "bar", "x": "c", "evil": 1}}])
    assert nb["version"] == 1 and nb["permissions"]["edit"] and [c["kind"] for c in nb["cells"]] == ["markdown", "sql"]
    assert nb["cells"][1]["options"] == {"chart": "bar", "x": "c"} and nb["cells"][1]["params"] == ["city"]
    items = sc.get(base(p), headers=p["h"]).json()["items"]
    assert [(i["id"], i["cell_count"], i["kinds"]) for i in items] == [(nb["id"], 2, ["markdown", "sql"])]
    r = sc.patch(f"{base(p)}/{nb['id']}", json={"version": 1, "title": "  Orders by city "}, headers=p["h"])
    assert r.status_code == 200 and r.json()["title"] == "Orders by city" and r.json()["version"] == 2
    d = sc.post(f"{base(p)}/{nb['id']}:duplicate", headers=p["h"])
    assert d.status_code == 201, d.text
    d = d.json()
    assert d["title"] == "Orders by city (copy)" and d["id"] != nb["id"] and d["version"] == 1
    assert [c["source"] for c in d["cells"]] == ["# Orders", "select {{city}} as c"] and d["params"] == nb["params"]
    assert {c["id"] for c in d["cells"]}.isdisjoint({c["id"] for c in nb["cells"]})
    assert sc.delete(f"{base(p)}/{nb['id']}", headers=p["h"]).status_code == 204
    assert sc.get(f"{base(p)}/{nb['id']}", headers=p["h"]).status_code == 404
    assert [i["id"] for i in sc.get(base(p), headers=p["h"]).json()["items"]] == [d["id"]]


def test_a_stale_save_is_refused_with_the_current_version(sc, project):
    p = project
    nb = new(sc, p, cells=[{"kind": "sql", "source": "select 1"}, {"kind": "markdown", "source": "note"}])
    a, b = [c["id"] for c in nb["cells"]]
    # Tab one saves from version 1: cells reordered, one edited, one added, one removed.
    r = sc.put(f"{base(p)}/{nb['id']}", headers=p["h"], json={
        "version": 1, "title": "Orders", "cells": [{"id": b, "kind": "markdown", "source": "note"},
                                                   {"kind": "sql", "source": "select 2"}]})
    assert r.status_code == 200, r.text
    v2 = r.json()
    assert v2["version"] == 2 and [c["source"] for c in v2["cells"]] == ["note", "select 2"] and v2["cells"][0]["id"] == b
    # Tab two still has version 1: refused, nothing overwritten.
    r = sc.put(f"{base(p)}/{nb['id']}", headers=p["h"], json={
        "version": 1, "title": "Mine", "cells": [{"id": a, "kind": "sql", "source": "select 'mine'"}]})
    assert r.status_code == 409, r.text
    err = r.json()["error"]
    assert err["details"]["current_version"] == 2 and err["details"]["your_version"] == 1 and err["next_step"]
    got = sc.get(f"{base(p)}/{nb['id']}", headers=p["h"]).json()
    assert got["title"] == "Orders" and got["version"] == 2
    assert sc.patch(f"{base(p)}/{nb['id']}", json={"version": 1, "title": "x"}, headers=p["h"]).status_code == 409
    # Saving again over it, from the version the 409 named, works.
    r = sc.put(f"{base(p)}/{nb['id']}", headers=p["h"], json={"version": 2, "title": "Mine", "cells": []})
    assert r.status_code == 200 and r.json()["version"] == 3 and r.json()["cells"] == []
    # A cell ID from elsewhere isn't accepted.
    r = sc.put(f"{base(p)}/{nb['id']}", headers=p["h"], json={
        "version": 3, "title": "x", "cells": [{"id": "nbc_00000000000000000000", "kind": "sql", "source": "select 1"}]})
    assert r.status_code == 422


def test_limits_on_notebooks_cells_sources_and_parameters(sc, project, monkeypatch):
    p = project
    r = sc.post(base(p), json={"title": "big", "cells": [{"kind": "sql", "source": "select 1"}] * (NB.MAX_CELLS + 1)},
                headers=p["h"])
    assert r.status_code == 422 and str(NB.MAX_CELLS) in r.json()["error"]["message"] and r.json()["error"]["next_step"]
    r = sc.post(base(p), json={"title": "big", "cells": [{"kind": "sql", "source": "x" * (NB.MAX_SOURCE + 1)}]},
                headers=p["h"])
    assert r.status_code == 422 and "KB" in r.json()["error"]["message"]
    r = sc.post(base(p), json={"title": "big", "cells": [{"kind": "markdown", "source": "x" * 90_000}] * 30},
                headers=p["h"])
    assert r.status_code == 422 and "MB" in r.json()["error"]["message"]
    r = sc.post(base(p), json={"title": "p", "params": [{"name": f"p{i}"} for i in range(NB.MAX_PARAMS + 1)]},
                headers=p["h"])
    assert r.status_code == 422
    for bad in ([{"name": "a"}, {"name": "a"}], [{"name": "1x"}], [{"name": "n", "type": "number", "default": "ten"}]):
        assert sc.post(base(p), json={"title": "p", "params": bad}, headers=p["h"]).status_code == 422, bad
    assert sc.post(base(p), json={"title": "   "}, headers=p["h"]).status_code == 422
    monkeypatch.setattr(NB, "MAX_NOTEBOOKS", 2)
    new(sc, p)
    nb = new(sc, p)
    r = sc.post(base(p), json={"title": "third"}, headers=p["h"])
    assert r.status_code == 422 and r.json()["error"]["details"]["limit"] == "max_notebooks"
    assert sc.post(f"{base(p)}/{nb['id']}:duplicate", headers=p["h"]).status_code == 422


def test_viewers_open_export_and_run_but_cannot_change(sc, project):
    p = project
    nb = new(sc, p, cells=[{"kind": "sql", "source": "select 1"}])
    v = viewer(sc, p)
    assert sc.get(base(p), headers=v).json()["can_edit"] is False
    got = sc.get(f"{base(p)}/{nb['id']}", headers=v)
    assert got.status_code == 200 and got.json()["permissions"] == {"edit": False, "run": True, "write_sql": False,
                                                                    "analytics": False, "teradata": False}
    assert sc.get(f"{base(p)}/{nb['id']}/export", headers=v).status_code == 200
    cid = nb["cells"][0]["id"]
    for method, path, body in [("post", base(p), {"title": "x"}),
                               ("put", f"{base(p)}/{nb['id']}", {"version": 1, "title": "x", "cells": []}),
                               ("patch", f"{base(p)}/{nb['id']}", {"version": 1, "title": "x"}),
                               ("delete", f"{base(p)}/{nb['id']}", None),
                               ("post", f"{base(p)}/{nb['id']}:duplicate", None),
                               ("post", f"{base(p)}/{nb['id']}:clear-outputs", None)]:
        r = getattr(sc, method)(path, headers=v, **({"json": body} if body is not None else {}))
        assert r.status_code == 403, (method, path, r.status_code, r.text)
    r = sc.post(f"{base(p)}:import", content=b'{"nbformat": 4, "cells": []}', headers=v)
    assert r.status_code == 403
    # Writes, Analytics and Teradata cells need editor access, with a message that says so.
    r = run_cell(sc, p, nb, h=v, options={"writes": True})
    assert r.status_code == 403 and "editor" in r.json()["error"]["message"] and r.json()["error"]["next_step"]
    r = run_cell(sc, p, nb, h=v, kind="analytics", source="select 1")
    assert r.status_code in (403, 422), r.text  # 422: no analytics session at all in this project
    r = run_cell(sc, p, nb, h=v, kind="teradata", source="select 1")
    assert r.status_code == 403 and "editor" in r.json()["error"]["message"]
    r = run_cell(sc, p, nb, h=v, kind="markdown", source="# x")
    assert r.status_code == 422


def test_a_notebook_id_of_one_project_is_not_found_in_another(sc, sapp, project):
    p = project
    nb = new(sc, p, cells=[{"kind": "sql", "source": "select 1"}])
    ws =sc.get(f"/v1/projects/{p['pid']}", headers=p["h"]).json()["workspace_id"]
    r = sc.post("/v1/projects", json={"workspace_id": ws, "name": "other-app"}, headers=p["h"])
    assert r.status_code == 202, r.text
    other = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    run(sapp)
    q = {"pid": other, "h": p["h"]}
    cid = nb["cells"][0]["id"]
    for method, path, body in [("get", f"{base(q)}/{nb['id']}", None), ("get", f"{base(q)}/{nb['id']}/export", None),
                               ("put", f"{base(q)}/{nb['id']}", {"version": 1, "title": "x", "cells": []}),
                               ("patch", f"{base(q)}/{nb['id']}", {"version": 1, "title": "x"}),
                               ("delete", f"{base(q)}/{nb['id']}", None),
                               ("post", f"{base(q)}/{nb['id']}:duplicate", None),
                               ("post", f"{base(q)}/{nb['id']}:clear-outputs", None),
                               ("post", f"{base(q)}/{nb['id']}:run", {}),
                               ("post", f"{base(q)}/{nb['id']}/cells/{cid}:run", {})]:
        r = getattr(sc, method)(path, headers=p["h"], **({"json": body} if body is not None else {}))
        assert r.status_code == 404, (method, path, r.status_code, r.text)
    assert sc.get(base(q), headers=p["h"]).json()["items"] == []
    # Another project's cell through this notebook isn't found either.
    nb2 = sc.post(base(q), json={"title": "B", "cells": [{"kind": "sql", "source": "select 2"}]}, headers=p["h"]).json()
    r = sc.post(f"{base(p)}/{nb['id']}/cells/{nb2['cells'][0]['id']}:run", json={}, headers=p["h"])
    assert r.status_code == 404
    # Another organization sees nothing at all.
    _, _, h2 = org(sc, account(sc, "mallory@example.com"), "Mallory Inc")
    assert sc.get(base(p), headers=h2).status_code == 404
    assert sc.get(f"{base(p)}/{nb['id']}", headers=h2).status_code == 404
    assert sc.post(f"{base(p)}/{nb['id']}/cells/{cid}:run", json={}, headers=h2).status_code == 404


def test_teradata_cells_need_an_attached_system(sc, project):
    p = project
    nb = new(sc, p, cells=[{"kind": "teradata", "source": "SELECT * FROM DBC.DBCInfoV"}])
    r = run_cell(sc, p, nb)
    assert r.status_code == 409 and "Teradata" in r.json()["error"]["message"] and r.json()["error"]["next_step"]


def test_the_mcp_and_assistant_tools_read_definitions_without_outputs(sc, sapp, project):
    from control_plane.models import Project, StrataNotebookCell
    from control_plane.strata import agents, assistant

    p = project
    nb = new(sc, p, params=[{"name": "c"}], cells=[{"kind": "sql", "source": "select {{c}}"}])
    with sapp.state.platform.sessions() as db:
        c = db.get(StrataNotebookCell, nb["cells"][0]["id"])
        c.output = {"columns": ["secret"], "rows": [["s3cr3t"]]}
        db.commit()
        proj = db.get(Project, p["pid"])
        listed = agents.call_tool(None, db, None, proj, "list_notebooks", {}, mode="read_only", actor="assistant")
        got = agents.call_tool(None, db, None, proj, "get_notebook", {"notebook_id": nb["id"]}, mode="read_only",
                               actor="assistant")
    assert listed["notebooks"][0]["id"] == nb["id"] and listed["notebooks"][0]["cell_count"] == 1
    assert got["cells"][0]["source"] == "select {{c}}" and "s3cr3t" not in json.dumps(got)
    names = {s["name"] for s in agents.tool_specs("read_only")}
    assert {"list_notebooks", "get_notebook"} <= names
    assert {"list_notebooks", "get_notebook"} <= {t[0] for t in assistant.ASSISTANT_TOOLS}
    assert assistant._no_pdb("get_notebook")  # reading a notebook doesn't wake the database


# ---- export and import -----------------------------------------------------------------------------------

def test_ipynb_export_then_import_round_trips_and_sql_export(sc, sapp, project):
    p = project
    nb = new(sc, p, title="Taxi: trips/day", params=[{"name": "day", "type": "date", "default": "2024-01-01"}],
             cells=[{"kind": "markdown", "source": "# Trips\nPer **day**."},
                    {"kind": "sql", "source": "select {{day}}::date as d", "options": {"chart": "line", "x": "d"}},
                    {"kind": "analytics", "source": "select count(*) from nyc_taxi.trips\nwhere pickup_date = {{day}}",
                     "options": {"session_id": "res_00000000000000000000"}},
                    {"kind": "teradata", "source": "SELECT 1", "options": {"writes": True}}])
    r = sc.get(f"{base(p)}/{nb['id']}/export", headers=p["h"])
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/x-ipynb+json")
    assert 'filename="Taxi-trips-day.ipynb"' in r.headers["content-disposition"]
    doc = r.json()
    assert doc["nbformat"] == 4 and doc["metadata"]["strata"]["title"] == "Taxi: trips/day"
    kinds = [(c["cell_type"], c["metadata"].get("strata_kind")) for c in doc["cells"]]
    assert kinds == [("markdown", None), ("code", "sql"), ("code", "analytics"), ("code", "teradata")]
    assert doc["cells"][2]["source"] == ["select count(*) from nyc_taxi.trips\n", "where pickup_date = {{day}}"]
    assert all(c.get("outputs", []) == [] for c in doc["cells"]) and "res_0000" not in r.text  # no results, no session
    assert doc["cells"][3]["metadata"]["strata_options"] == {"writes": True}
    r = sc.post(f"{base(p)}:import", content=r.content, headers={**p["h"], "Content-Type": "application/x-ipynb+json"})
    assert r.status_code == 201, r.text
    imp = r.json()
    assert imp["title"] == "Taxi: trips/day" and imp["params"] == nb["params"] and imp["import"]["imported"] == 4
    assert [(c["kind"], c["source"], c["options"]) for c in imp["cells"]] == \
        [(c["kind"], c["source"], {k: v for k, v in c["options"].items() if k != "session_id"}) for c in nb["cells"]]
    assert not audits(sapp, "notebook.run")  # nothing ran on import
    s = sc.get(f"{base(p)}/{nb['id']}/export?format=sql", headers=p["h"])
    assert s.status_code == 200 and s.headers["content-type"].startswith("application/sql")
    text = s.text
    assert "-- [1] Markdown\n-- # Trips\n-- Per **day**." in text and "select {{day}}::date as d;" in text
    assert "-- [3] Analytics (DuckDB)" in text and "-- [4] Teradata (allows changes)\nSELECT 1;" in text
    assert '{{day}} (date), default "2024-01-01"' in text


def test_tm_nb_7_titles_cannot_break_out_of_the_sql_exports_comment(sc, project):
    import re

    p = project
    bad = re.compile("[\\x00-\\x1f\\x7f\\x85\\u2028\\u2029]")
    cells = [{"kind": "sql", "source": "select 1"}]

    def sql_header(nb_id):
        s = sc.get(f"{base(p)}/{nb_id}/export?format=sql", headers=p["h"])
        assert s.status_code == 200, s.text
        head = s.text.split("-- [1] ")[0].splitlines()
        assert head and all(ln.startswith("--") or ln == "" for ln in head), head
        assert not any(ln.strip() and not ln.startswith("--") for ln in head)
        assert "\nDROP" not in s.text and "\rDROP" not in s.text

    made = new(sc, p, title="Weekly\rDROP TABLE orders;", cells=cells)
    assert made["title"] == "Weekly DROP TABLE orders;"
    sql_header(made["id"])
    nb = new(sc, p, title="Orders", cells=cells)
    r = sc.patch(f"{base(p)}/{nb['id']}", json={"version": 1, "title": "Monthly\n\r\x0bDROP TABLE orders;\u2028--"},
                 headers=p["h"])
    assert r.status_code == 200 and r.json()["title"] == "Monthly DROP TABLE orders; --"
    sql_header(nb["id"])
    doc = {"nbformat": 4, "metadata": {"strata": {"title": "Daily\nDROP TABLE orders;"}},
           "cells": [{"cell_type": "code", "source": "select 1", "metadata": {"strata_kind": "sql"}}]}
    h = {**p["h"], "Content-Type": "application/x-ipynb+json"}
    imp = sc.post(f"{base(p)}:import", content=json.dumps(doc).encode(), headers=h)
    assert imp.status_code == 201, imp.text
    assert imp.json()["title"] == "Daily DROP TABLE orders;"
    sql_header(imp.json()["id"])
    imp = sc.post(f"{base(p)}:import", params={"title": "Hourly\r\nDROP TABLE orders;\x85x"},
                  content=json.dumps(doc).encode(), headers=h)
    assert imp.status_code == 201 and imp.json()["title"] == "Hourly DROP TABLE orders; x"
    sql_header(imp.json()["id"])
    for nb_id in (made["id"], nb["id"], imp.json()["id"]):
        assert not bad.search(sc.get(f"{base(p)}/{nb_id}", headers=p["h"]).json()["title"])


def test_tm_nb_7_to_sql_comments_every_line_of_a_title_already_stored(monkeypatch):
    stored = NB.StrataNotebook(id="nb_x", title="Old\nDROP TABLE orders;\r\u2028drop table x", params=[])
    monkeypatch.setattr(NB, "_cells", lambda db, nb_id: [])
    text = NB.to_sql(None, stored)
    assert all(ln.startswith("--") for ln in text.splitlines() if ln), text


def test_import_checks_size_and_structure_and_never_runs_anything(sc, sapp, project):
    p = project
    h = {**p["h"], "Content-Type": "application/json"}

    def imp(doc, **kw):
        raw = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
        return sc.post(f"{base(p)}:import", content=raw, headers=h, **kw)

    assert imp(b"not json").status_code == 422
    assert imp(b"\xff\xfe").status_code == 422
    assert imp([1, 2]).status_code == 422
    assert imp({"nbformat": 3, "cells": []}).status_code == 422
    assert imp({"nbformat": 4, "cells": {}}).status_code == 422
    assert imp({"nbformat": 4, "cells": ["x"]}).status_code == 422
    assert imp({"nbformat": 4, "cells": [{"cell_type": "code", "source": 7}]}).status_code == 422
    assert imp({"nbformat": 4, "metadata": {"strata": {"params": [{"name": "1bad"}]}}, "cells": []}).status_code == 422
    big = {"nbformat": 4, "cells": [{"cell_type": "markdown", "source": "x" * (NB.MAX_IMPORT_BYTES + 10)}]}
    r = imp(big)
    assert r.status_code == 413 and r.json()["error"]["details"]["max"] == NB.MAX_IMPORT_BYTES
    r = imp({"nbformat": 4, "cells": [{"cell_type": "markdown", "source": "x"}] * (NB.MAX_CELLS + 1)})
    assert r.status_code == 422
    deep = b'{"nbformat": 4, "cells": ' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    assert imp(deep).status_code in (413, 422)
    # A Python notebook: markdown kept, raw and unknown cells ignored, code kept as a Markdown block
    # (never as something that runs), outputs dropped.
    py = {"nbformat": 4, "nbformat_minor": 4, "metadata": {"kernelspec": {"name": "python3", "language": "python"}},
          "cells": [{"cell_type": "markdown", "source": ["# Hi\n", "there"]},
                    {"cell_type": "raw", "source": "raw"}, {"cell_type": "widget-of-the-future", "source": "?"},
                    {"cell_type": "code", "source": "import os; os.system('id')", "execution_count": 3,
                     "outputs": [{"output_type": "stream", "text": "uid=0"}]},
                    {"cell_type": "code", "metadata": {"strata_kind": "sql"}, "source": "select 1"}]}
    r = imp(py, params={"title": "From Jupyter"})
    assert r.status_code == 201, r.text
    got = r.json()
    assert got["title"] == "From Jupyter" and got["import"] == {"imported": 3, "ignored": 2, "converted": 1}
    assert [(c["kind"], c["source"]) for c in got["cells"]] == [
        ("markdown", "# Hi\nthere"), ("markdown", "```python\nimport os; os.system('id')\n```"), ("sql", "select 1")]
    assert "uid=0" not in r.text and all(c["output"] is None for c in got["cells"])
    assert not audits(sapp, "notebook.run")


# ---- markdown is rendered without HTML (the console's renderer, in node and in Chromium) -------------

def _node(code: str):
    node = shutil.which("node")
    if not node:
        pytest.skip("needs node")
    out = subprocess.run([node, "-e", code], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


EVIL_MD = ("# Title <script>alert(1)</script>\n\n"
           "Hello <img src=x onerror=alert(1)> **bold** and *it* and `<b>code</b>`.\n\n"
           "[ok](https://example.com/a?b=1) [js](javascript:alert(1)) [data](data:text/html,<script>x</script>) "
           "[rel](/dashboard) [vb](  JaVaScRiPt:alert(1))\n\n"
           "- one <iframe src=//evil>\n- two\n\n```\n<script>alert(2)</script>\n```\n\n> quote <svg onload=alert(3)>")


def test_markdown_is_parsed_into_text_and_only_http_links():
    js = JS.read_text()
    got = _node("global.window = {};\n" + js + "\nconst M = window.StrataNotebooks.markdown;\n"
                "console.log(JSON.stringify({blocks: M.parse(" + json.dumps(EVIL_MD) + "), "
                "hrefs: ['https://x.y/z', 'http://a', 'javascript:alert(1)', ' JAVASCRIPT:x', 'data:text/html,x', "
                "'vbscript:x', '//evil.com', '/rel', 'mailto:a@b', 'https://u:p@h/'].map(M.safeHref)}));")
    blocks = got["blocks"]
    kinds = [b["t"] for b in blocks]
    assert kinds == ["h", "p", "p", "ul", "pre", "quote"], kinds
    flat = json.dumps(blocks)
    # Every piece of HTML is plain text in a text node; links are http(s) only.
    assert '"<script>alert(1)</script>"' in flat or "<script>alert(1)</script>" in flat
    links = [n for b in blocks for n in _walk(b) if n.get("t") == "a"]
    assert [ln["href"] for ln in links] == ["https://example.com/a?b=1"]
    assert got["hrefs"] == ["https://x.y/z", "http://a/", None, None, None, None, None, None, None, None]


def _walk(node):
    if isinstance(node, dict):
        yield node
        for k in ("c", "items"):
            for x in node.get(k) or []:
                if isinstance(x, list):
                    for y in x:
                        yield from _walk(y)
                else:
                    yield from _walk(x)


def test_notebooks_page_renders_safely_in_chromium(tmp_path):
    """Smoke test of the Notebooks page module in Chromium: the list (empty state), and a notebook
    with an evil Markdown cell, a SQL cell and a saved output, from stubbed API answers. No script
    runs from the notebook's content, links are http(s) only, and no page error is raised."""
    node = shutil.which("node")
    if not node or subprocess.run([node, "-e", "require('playwright')"], capture_output=True).returncode != 0:
        pytest.skip("node and playwright are needed for the browser check")
    html = tmp_path / "nb.html"
    css = (ROOT / "control_plane/strata/static/strata.css").read_text() + \
        (ROOT / "control_plane/strata/static/notebooks.css").read_text()
    nb = {"id": "nbk_1", "title": "Evil <b>title</b>", "version": 3, "save_outputs": True,
          "params": [{"name": "city", "type": "text", "default": "Paris"}],
          "permissions": {"edit": True, "run": True, "write_sql": True, "analytics": True, "teradata": True},
          "cells": [{"id": "nbc_1", "kind": "markdown", "source": EVIL_MD, "options": {}, "params": []},
                    {"id": "nbc_2", "kind": "sql", "source": "select {{city}} as c, 1 as n", "options": {"chart": "bar"},
                     "params": ["city"], "output": {"columns": ["c", "n"], "types": ["text", "int4"],
                                                    "rows": [["<img src=x onerror=alert(9)>", 1]], "row_count": 1,
                                                    "saved_rows": 1, "truncated": False},
                     "output_at": "2026-11-27T10:00:00+00:00", "output_ms": 3.2}]}
    script = JS.read_text()
    html.write_text("<!doctype html><html><head><meta charset='utf-8'><style>" + css + "</style></head><body>"
                    "<div id='list'></div><div id='one'></div><script>" + script + "</script></body></html>")
    runner = tmp_path / "check.js"
    runner.write_text(r"""
const { chromium } = require("playwright");
const fs = require("fs");
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const errors = [], dialogs = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("dialog", (d) => { dialogs.push(d.message()); d.dismiss(); });
  await page.route("**/*", (r) => r.request().url().startsWith("file:") ? r.continue() : r.abort());
  await page.goto("file://" + process.argv[2]);
  const nb = JSON.parse(process.argv[3]);
  await page.evaluate(async (nb) => {
    function h(tag, props) {
      const el = document.createElement(tag);
      for (const k of Object.keys(props || {})) {
        const v = props[k]; if (v == null || v === false) continue;
        if (k === 'class') el.className = v; else if (k === 'text') el.textContent = String(v);
        else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
        else if (k.slice(0, 2) === 'on' && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else if (['value', 'checked', 'disabled', 'selected', 'hidden', 'readOnly'].includes(k)) el[k] = v;
        else el.setAttribute(k, v === true ? '' : String(v));
      }
      for (let i = 2; i < arguments.length; i++) add(el, arguments[i]);
      return el;
    }
    function add(el, kid) { if (kid == null || kid === false) return; if (Array.isArray(kid)) { kid.forEach((k) => add(el, k)); return; } el.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid))); }
    function mount(el) { el.replaceChildren(); add(el, Array.prototype.slice.call(arguments, 1)); return el; }
    const calls = [];
    const K = { h, mount, add, icon: () => document.createElement('span'), enc: encodeURIComponent,
      cp: async (org, path, o) => { calls.push(path); if (/\/notebooks$/.test(path)) return { items: [], can_edit: true, limits: {} }; if (/sessions|services|resources/.test(path)) return { items: [] }; if (/ec\/teradata$/.test(path)) return { tools: 'off' }; return nb; },
      busy: async (b, fn) => fn(), toast: () => {}, modal: () => ({ close() {} }), confirmBox: async () => false,
      errorBox: (e) => h('div', { text: e.message }), loading: (t) => h('div', { text: t }), fmtAgo: () => 'just now',
      fmtDate: (s) => s, parseDate: (s) => new Date(s), go: () => {}, local: { get: () => null, set() {}, del() {} },
      session: { get: () => null, set() {}, del() {} }, Halt: function Halt() {}, setTitle: () => {},
      resultGrid: (r) => h('table', { class: 'grid' }, (r.rows || []).map((row) => h('tr', null, row.map((v) => h('td', { text: String(v) }))))),
      widgetBody: (w) => h('div', { class: 'chart', text: w.chart }), cellText: (v) => v == null ? null : String(v) };
    const m = window.StrataNotebooks(K);
    const ctx = { orgId: 'org', pid: 'prj', base: '/dashboard/org/org/project/prj', project: { name: 'p' }, org: { role: 'owner' } };
    await m.renderList(ctx, document.getElementById('list'));
    await m.renderNotebook(ctx, document.getElementById('one'), 'nbk_1');
  }, nb);
  await page.waitForTimeout(300);
  const out = await page.evaluate(() => ({
    scripts: document.querySelectorAll('#one script, #list script, #one img, #one iframe, #one svg[onload]').length,
    anchors: [...document.querySelectorAll('#one .nb-md a')].map((a) => a.getAttribute('href')),
    rels: [...document.querySelectorAll('#one .nb-md a')].map((a) => a.getAttribute('rel')),
    md: (document.querySelector('#one .nb-md') || {}).innerText || '',
    title: (document.querySelector('#one .nb-title') || {}).value || (document.querySelector('#one .nb-title') || {}).textContent,
    empty: document.querySelector('#list').innerText,
    cells: document.querySelectorAll('#one .nb-cell').length,
    status: (document.querySelector('#one .nb-out-status') || {}).innerText || '',
  }));
  out.errors = errors; out.dialogs = dialogs;
  console.log(JSON.stringify(out));
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
""")
    r = subprocess.run([node, str(runner), str(html), json.dumps(nb)], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["errors"] == [] and out["dialogs"] == [], out
    assert out["scripts"] == 0, out
    assert out["anchors"] == ["https://example.com/a?b=1"] and out["rels"] == ["noopener noreferrer nofollow"]
    assert "<script>alert(1)</script>" in out["md"] and "<img src=x onerror=alert(1)>" in out["md"]
    assert out["title"] == "Evil <b>title</b>" and out["cells"] == 2
    assert "No notebooks yet" in out["empty"] and "Markdown" in out["empty"]
    assert "1 row" in out["status"] and "saved" in out["status"].lower()


# ---- running cells, on real Postgres -----------------------------------------------------------------

ORDERS = ("create table orders (id int primary key, city text, amount numeric(10,2)); "
          "insert into orders select g, (array['Paris','Oslo','Lima'])[1 + g % 3], g * 1.5 from generate_series(1, 300) g")


@needs_pg
def test_sql_cells_run_read_only_bound_capped_and_saved(sc, sapp, project):
    p = project
    sql(sc, p, ORDERS)
    nb = new(sc, p, params=[{"name": "city", "default": "Paris"}, {"name": "min", "type": "number", "default": "10"}],
             cells=[{"kind": "sql", "source": "select count(*) as n from orders where city = {{city}} and amount > {{min}}"},
                    {"kind": "sql", "source": "select g from generate_series(1, 5000) g"},
                    {"kind": "sql", "source": "delete from orders"},
                    {"kind": "markdown", "source": "done"}])
    r = run_cell(sc, p, nb, 0)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["rows"] == [[98]] and res["row_count"] == 1 and res["params_bound"] == 2 and res["elapsed_ms"] >= 0
    assert res["saved"] and res["saved_at"]
    assert run_cell(sc, p, nb, 0, params={"city": "Oslo", "min": "400"}).json()["rows"] == [[11]]
    # The injection attempt is a value compared with city, not SQL: no row matches, nothing is dropped.
    evil = "Paris' or '1'='1'; drop table orders; --"
    r = run_cell(sc, p, nb, 0, params={"city": evil})
    assert r.status_code == 200 and r.json()["rows"] == [[0]], r.text
    assert sql(sc, p, "select count(*) from orders")["rows"] == [[300]]
    r = run_cell(sc, p, nb, 0, params={"min": "1; drop table orders"})
    assert r.status_code == 422 and sql(sc, p, "select count(*) from orders")["rows"] == [[300]]
    # A big result: 1000 rows back (the SQL editor's cap), truncated; 100 saved with the cell.
    r = run_cell(sc, p, nb, 1)
    big = r.json()
    assert big["row_count"] == 1000 and big["truncated"]
    got = sc.get(f"{base(p)}/{nb['id']}", headers=p["h"]).json()
    out = got["cells"][1]["output"]
    assert len(out["rows"]) == 100 and out["truncated"] and out["row_count"] == 1000 and got["cells"][1]["output_at"]
    assert len(json.dumps(out)) <= NB.SAVED_BYTES
    # Read-only unless "Allow changes": the delete fails, and the error is saved with the cell.
    r = run_cell(sc, p, nb, 2)
    assert r.status_code == 422 and "read-only" in r.text, r.text
    assert sc.get(f"{base(p)}/{nb['id']}", headers=p["h"]).json()["cells"][2]["output_error"]
    assert sql(sc, p, "select count(*) from orders")["rows"] == [[300]]
    # Edited text that isn't saved yet runs, but isn't saved as the cell's output.
    r = run_cell(sc, p, nb, 0, source="select 42 as answer")
    assert r.json()["rows"] == [[42]] and not r.json()["saved"]
    # Run all stops at the first error (the delete) and skips Markdown.
    r = sc.post(f"{base(p)}/{nb['id']}:run", json={}, headers=p["h"])
    ra = r.json()
    assert r.status_code == 200 and ra["ran"] == 2 and ra["cells"] == 3 and ra["stopped_at"] == nb["cells"][2]["id"]
    assert ra["results"][-1]["ok"] is False and "read-only" in ra["results"][-1]["error"]["message"]
    # Clear outputs.
    got = sc.post(f"{base(p)}/{nb['id']}:clear-outputs", headers=p["h"]).json()
    assert all(c["output"] is None and c["output_error"] is None for c in got["cells"])
    # Every run is audited with a digest of its SQL, never the values of its parameters.
    events = audits(sapp, "notebook.run")
    assert events and all(evil not in json.dumps(e.details or {}, default=str) for e in events)
    assert any(e.details.get("params") == ["city", "min"] for e in events)


@needs_pg
def test_writes_follow_the_sql_editors_rules(sc, sapp, project):
    p = project
    sql(sc, p, ORDERS)
    nb = new(sc, p, params=[{"name": "id", "type": "number"}],
             cells=[{"kind": "sql", "source": "delete from orders where id = {{id}}", "options": {"writes": True}},
                    {"kind": "sql", "source": "create table t2 (a int); insert into t2 values (1); select * from t2",
                     "options": {"writes": True}},
                    {"kind": "sql", "source": "select count(*) from orders"}])
    v = viewer(sc, p)
    r = run_cell(sc, p, nb, 0, h=v, params={"id": "1"})
    assert r.status_code == 403 and "editor" in r.json()["error"]["message"]
    r = run_cell(sc, p, nb, 0, params={"id": "1"})
    assert r.status_code == 200 and r.json()["command"] == "DELETE 1" and r.json()["rowcount"] == 1, r.text
    r = run_cell(sc, p, nb, 1)  # several statements, as in the SQL editor, when there are no parameters
    assert r.status_code == 200 and r.json()["rows"] == [[1]], r.text
    # A viewer runs read-only SQL; nothing is saved from a viewer's run.
    r = run_cell(sc, p, nb, 2, h=v)
    assert r.status_code == 200 and r.json()["rows"] == [[299]] and not r.json()["saved"]
    assert sc.get(f"{base(p)}/{nb['id']}", headers=p["h"]).json()["cells"][2]["output"] is None
    events = [e for e in audits(sapp, "notebook.run") if e.details.get("writes")]
    assert events and events[0].details.get("sql_excerpt", "").startswith("delete from orders")


@needs_pg
def test_runs_are_rate_limited_per_project(sc, project, monkeypatch):
    p = project
    monkeypatch.setattr(NB, "RUNS_PER_MINUTE", 2)
    nb = new(sc, p, cells=[{"kind": "sql", "source": "select 1"}])
    assert run_cell(sc, p, nb).status_code == 200
    assert run_cell(sc, p, nb).status_code == 200
    r = run_cell(sc, p, nb)
    assert r.status_code == 429 and r.json()["error"]["next_step"]


@needs_pg
def test_analytics_cells_run_on_the_session_runner_with_bound_parameters(sc, sapp, project):
    from tests.test_strata_db import analytics_session

    p = project
    sql(sc, p, ORDERS)
    sid = analytics_session(sc, sapp, p)
    assert sc.post(f"/strata/v1/projects/{p['pid']}/analytics/{sid}/import", json={"table": "orders"},
                   headers=p["h"]).status_code == 200
    nb = new(sc, p, params=[{"name": "city", "default": "Lima"}, {"name": "min", "type": "number", "default": "0"}],
             cells=[{"kind": "analytics", "source": "select count(*) as n from orders where city = {{city}} and amount > {{min}}",
                     "options": {"session_id": sid}},
                    {"kind": "analytics", "source": "create table x as select 1", "options": {"session_id": sid}},
                    {"kind": "analytics", "source": "select * from read_csv('/etc/passwd')", "options": {"session_id": sid}},
                    {"kind": "analytics", "source": "select 1; select {{min}}", "options": {"session_id": sid}}])
    r = run_cell(sc, p, nb, 0)
    assert r.status_code == 200 and r.json()["rows"] == [[100]] and r.json()["saved"], r.text
    r = run_cell(sc, p, nb, 0, params={"city": "Lima' OR 1=1 --", "min": "100.5"})
    assert r.status_code == 200 and r.json()["rows"] == [[0]], r.text
    assert run_cell(sc, p, nb, 1).status_code == 422  # a read-only connection unless "Allow changes"
    assert run_cell(sc, p, nb, 2).status_code == 422  # files stay off
    r = run_cell(sc, p, nb, 3)
    assert r.status_code == 422 and "one statement" in r.text
    tables = sc.get(f"/strata/v1/projects/{p['pid']}/analytics/{sid}/tables", headers=p["h"]).json()["tables"]
    assert [t["table_name"] for t in tables] == ["orders"]
    v = viewer(sc, p)
    r = run_cell(sc, p, nb, 0, h=v)
    assert r.status_code == 403 and "editor" in r.json()["error"]["message"]
    # "Add to dashboard" from the cell: the dashboards' :from-query route, on the same session.
    r = sc.post(f"/strata/v1/projects/{p['pid']}/dashboards:from-query", headers=p["h"],
                json={"title": "Lima", "query": "select count(*) as n from orders where city = 'Lima'",
                      "source": "analytics", "session_id": sid})
    assert r.status_code == 201 and r.json()["widgets"][0]["result"]["rows"] == [[100]], r.text


@needs_pg
def test_an_environment_bound_identity_is_refused(sc, sapp, project):
    from tests.test_threat_model_dataplane import _service_identity

    p = project
    nb = new(sc, p, cells=[{"kind": "sql", "source": "select 1"}])
    h, _ = _service_identity(sc, sapp, p)
    assert sc.get(base(p), headers=h).status_code == 403
    assert sc.get(f"{base(p)}/{nb['id']}", headers=h).status_code == 403
    assert run_cell(sc, p, nb, h=h).status_code == 403
