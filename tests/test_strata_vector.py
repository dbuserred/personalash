"""Vector search is pgvector in the project's own Postgres: enabling the engine installs it in
every branch, the plan's dimension limit is enforced, similarity search works over SQL, REST and
RPC, branches carry it, and disabling removes it."""
import pytest

from tests.test_strata import MERCURY_URL, needs_pg, project, run, sapp, sc, sql  # noqa: F401  (fixtures)
from tests.test_strata_ai import agent_token, call
from tests.test_strata_db import make_branch


def _has_pgvector() -> bool:
    if not MERCURY_URL:
        return False
    import psycopg

    with psycopg.connect(MERCURY_URL) as conn:
        return bool(conn.execute("SELECT 1 FROM pg_available_extensions WHERE name = 'vector'").fetchone())


needs_vector = pytest.mark.skipif(not _has_pgvector(), reason="needs pgvector on the test Postgres")


def enable_vector(sc, sapp, p):
    r = sc.post(f"/v1/projects/{p['pid']}/services", json={"service": "vector"}, headers=p["h"])
    assert r.status_code == 202, r.text
    run(sapp, 12)
    items = sc.get(f"/v1/projects/{p['pid']}/resources", headers=p["h"]).json()["items"]
    svc = {r["service"]: r for r in items if r["kind"] == "service"}
    assert svc["vector"]["state"] == "ready" and svc["ec"]["state"] == "ready", svc.get("vector")
    return svc["vector"]


@needs_pg
@needs_vector
def test_vector_search_is_pgvector_in_the_projects_database(sc, project, sapp):
    p = project
    vec = enable_vector(sc, sapp, p)
    assert vec["outputs"]["extension"] == "pgvector" and vec["outputs"]["max_dimensions"] == 1536
    sql(sc, p, """create table docs (id serial primary key, body text, embedding vector(3));
                  alter table docs enable row level security;
                  create policy "read all" on docs for select using (true);
                  insert into docs (body, embedding) values ('cat', '[1,0,0]'), ('dog', '[0.9,0.1,0]'), ('car', '[0,0,1]')""")
    rows = sql(sc, p, "select body from docs order by embedding <=> '[1,0,0]' limit 2")["rows"]
    assert rows == [["cat"], ["dog"]]

    # The Free plan's limit: 1,536 dimensions.
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": "create table big (e vector(3072))"}, headers=p["service"])
    assert r.status_code in (400, 422) and "more dimensions than this plan allows (1536)" in r.text, r.text
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": "alter table docs add column e2 vector(2000)"},
                headers=p["service"])
    assert r.status_code in (400, 422), r.text
    sql(sc, p, "create table ok (e vector(1536))")

    # REST: write a vector as a JSON array, read it back; similarity search through an RPC function.
    rest = f"{p['base']}/rest/v1"
    r = sc.post(f"{rest}/docs", json={"body": "kitten", "embedding": [0.95, 0.05, 0]}, headers=p["service"])
    assert r.status_code in (200, 201), r.text
    sql(sc, p, """create function match_docs(query vector(3), k int) returns setof docs language sql stable as
                  $$ select * from docs order by embedding <=> query limit k $$""")
    r = sc.post(f"{rest}/rpc/match_docs", json={"query": [1, 0, 0], "k": 2}, headers=p["anon"])
    assert r.status_code == 200, r.text
    assert [d["body"] for d in r.json()] == ["cat", "kitten"]
    # pgvector's own functions aren't part of the project's API.
    names = {f["name"] for f in sc.get(f"{rest}/", headers=p["service"]).json()["functions"]}
    assert names == {"match_docs"}, names

    # Advisors: an unindexed vector column, until it has an HNSW index.
    a = agent_token(sc, p)
    titles = {x["title"] for x in call(sc, p, a["token"], "get_advisors")["structuredContent"]["advisors"]}
    assert "Vector column embedding has no similarity index" in titles
    assert not [t for t in titles if "SECURITY DEFINER" in t]
    sql(sc, p, "create index on docs using hnsw (embedding vector_cosine_ops)")
    titles = {x["title"] for x in call(sc, p, a["token"], "get_advisors")["structuredContent"]["advisors"]}
    assert "Vector column embedding has no similarity index" not in titles

    # A branch is a copy: the extension, the data and the limit come with it.
    make_branch(sc, sapp, p, "dev")
    q = f"{p['base']}/pg/v1/query?branch=dev"
    r = sc.post(q, json={"query": "select body from docs order by embedding <-> '[0,0,1]' limit 1"}, headers=p["service"])
    assert r.status_code == 200 and r.json()["rows"] == [["car"]], r.text
    assert sc.post(q, json={"query": "create table big (e vector(3072))"}, headers=p["service"]).status_code in (400, 422)

    # Disabling removes pgvector (and the vector columns) from every branch; EC stays.
    r = sc.delete(f"/v1/projects/{p['pid']}/services/vector?confirm=true", headers=p["h"])
    assert r.status_code == 202, r.text
    run(sapp, 12)
    for url in (f"{p['base']}/pg/v1/query", q):
        r = sc.post(url, json={"query": "select count(*) from pg_extension where extname = 'vector'"},
                    headers=p["service"])
        assert r.json()["rows"] == [[0]], (url, r.text)
    cols = [c["name"] for c in sc.get(f"{p['base']}/pg/v1/tables", headers=p["service"]).json()["tables"][0]["columns"]]
    assert "embedding" not in cols


@needs_pg
@needs_vector
def test_the_project_owner_cant_install_pgvector_or_lift_the_limit(sc, project, sapp):
    p = project
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": "create extension vector"}, headers=p["service"])
    assert r.status_code in (400, 403, 422), r.text           # only the platform installs it
    enable_vector(sc, sapp, p)
    for q in ("update _cp_vector.settings set max_dimensions = 100000", "drop event trigger _cp_vector_dims",
              "alter event trigger _cp_vector_dims disable"):
        r = sc.post(f"{p['base']}/pg/v1/query", json={"query": q}, headers=p["service"])
        assert r.status_code in (400, 403, 422), (q, r.text)


@needs_pg
@needs_vector
def test_the_dashboards_vector_snippet_runs_as_written(sc, project, sapp):
    """The SQL editor's "Vector search" snippet (also behind "Try it in the SQL editor")."""
    import json
    import re
    from pathlib import Path

    js = (Path(__file__).parent.parent / "control_plane/strata/static/app.js").read_text()
    m = re.search(r"\['Vector search', (\"(?:[^\"\\]|\\.)*\")\]", js)
    snippet = json.loads(m.group(1))
    p = project
    enable_vector(sc, sapp, p)
    for _ in range(2):  # run twice, as people do: nothing "already exists", no rows are duplicated
        r = sc.post(f"{p['base']}/pg/v1/query", json={"query": snippet}, headers=p["service"])
        assert r.status_code == 200, r.text
        assert [row[1] for row in r.json()["rows"]] == ["cats purr", "kittens play"]
    assert sql(sc, p, "select count(*) from public.documents")["rows"] == [[3]]
    r = sc.post(f"{p['base']}/rest/v1/rpc/match_documents", json={"query": [0, 0, 1], "k": 1}, headers=p["anon"])
    assert r.status_code == 200 and r.json()[0]["content"] == "cars drive", r.text
