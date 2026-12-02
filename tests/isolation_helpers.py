"""Shared helpers for the data-plane isolation regression tests (tests/test_engine_isolation_regressions.py,
tests/test_terminal_isolation_regressions.py): other tenants, each with a ready project on the engine."""
import uuid

import psycopg

from tests.conftest import MERCURY_URL
from tests.test_strata import account, org, run


def new_project(c, app, h, workspace_id, name):
    r = c.post("/v1/projects", json={"workspace_id": workspace_id, "name": name},
               headers={**h, "Idempotency-Key": uuid.uuid4().hex})
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    run(app)
    assert c.get(f"/v1/projects/{pid}", headers=h).json()["state"] == "ready"
    return describe(c, pid, h)


def describe(c, pid, h):
    api = c.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    base = api["url"].split("://", 1)[1].split("/", 1)[1]
    return {"pid": pid, "h": h, "base": "/" + base, "anon": {"apikey": api["anon_key"]},
            "service": {"apikey": api["service_role_key"]}, "api": api}


def tenant_project(c, app, email, org_name, name="victim-app"):
    """Another organization (another tenant) with one ready project."""
    s = account(c, email)
    o, t, h = org(c, s, org_name)
    run(app, 5)
    p = new_project(c, app, h, t["workspace_id"], name)
    p.update(org=o, s=s, token=t["token"], workspace_id=t["workspace_id"])
    return p


def sql(c, p, query):
    return c.post(f"{p['base']}/pg/v1/query", json={"query": query}, headers=p["service"])


def sql_ok(c, p, query):
    r = sql(c, p, query)
    assert r.status_code == 200, r.text
    return r.json()


def main_endpoint(c, p):
    items = c.get(f"/v1/projects/{p['pid']}/resources", params={"kind": "endpoint"}, headers=p["h"]).json()["items"]
    eps = [e for e in items if e["kind"] == "endpoint" and not e.get("deleted_at")]
    assert eps, items
    return eps[0]


def endpoint_credentials(c, p):
    """The endpoint login (e_*) and its password, the way a project editor (or the gateway) gets them."""
    ep = main_endpoint(c, p)
    r = c.post(f"/v1/projects/{p['pid']}/resources/{ep['id']}/credentials:reveal", headers=p["h"])
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["user"].startswith("e_"), j
    return j  # user, database, password, connection_uri


def admin_url(dbname=None):
    return MERCURY_URL if dbname is None else MERCURY_URL.rsplit("/", 1)[0] + "/" + dbname


def admin_rows(q, params=None, dbname=None):
    with psycopg.connect(admin_url(dbname), autocommit=True) as conn:
        return conn.execute(q, params).fetchall()


def admin_exec(q, params=None, dbname=None):
    with psycopg.connect(admin_url(dbname), autocommit=True) as conn:
        conn.execute(q, params)


def try_connect(user, password, dbname):
    """None when the login could connect (and ran SELECT 1), else the error text."""
    from urllib.parse import urlparse

    u = urlparse(MERCURY_URL)
    try:
        with psycopg.connect(host=u.hostname, port=u.port or 5432, dbname=dbname, user=user, password=password,
                             connect_timeout=5) as conn:
            conn.execute("SELECT 1").fetchone()
        return None
    except psycopg.Error as exc:
        return str(exc)


def drop_all_branch_databases(app):
    mercury = app.state.platform.registry.get("mercury")
    if not getattr(mercury, "real", False):
        return
    from sqlalchemy import select

    from control_plane.adapters.mercury import db_name
    from control_plane.models import Resource

    with app.state.platform.sessions() as db:
        ids = list(db.scalars(select(Resource.id).where(Resource.kind == "branch", Resource.service == "mercury")))
    for rid in ids:
        try:
            mercury.backend.drop_database(db_name(rid))
        except Exception:  # noqa: BLE001
            pass
