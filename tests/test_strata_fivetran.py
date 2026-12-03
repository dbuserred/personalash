"""Fivetran (control_plane/strata/fivetran): the account's key, Strata as a Fivetran destination (the
loader role and Fivetran's setup tests, which really log in), Strata as a Fivetran source (the
reader role, query-based replication, the pipeline node, Sync now), rotation and removal, against a
fake of Fivetran's API (tests/fake_fivetran.py) and a real Postgres; the TM-FIVETRAN-* rows of
docs/threat-model.md."""
import dataclasses
import json

import psycopg
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import create_app, outbound
from control_plane.models import (
    AuditEvent,
    LogEntry,
    StrataFivetran,
    StrataPgEndpoint,
    StrataPipeline,
)
from control_plane.strata.fivetran import client as C
from control_plane.strata.fivetran import core as F
from control_plane.strata.teradata.cloud import limits as td_limits
from tests.conftest import MERCURY_URL
from tests.fake_fivetran import FakeFivetran
from tests.test_strata import account, org, run

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")


@pytest.fixture(autouse=True)
def _limits():
    td_limits.hits.clear()
    F._status_cache.clear()
    yield
    td_limits.hits.clear()


@pytest.fixture
def ft(monkeypatch):
    f = FakeFivetran()
    monkeypatch.setattr(outbound, "request", f.request)
    return f


@pytest.fixture
def fapp(settings):
    return create_app(dataclasses.replace(settings, strata_show_links=True, pg_endpoint_mode="direct"))


@pytest.fixture
def fc(fapp):
    with TestClient(fapp) as c:
        yield c


@pytest.fixture
def world(fc, fapp):
    s = account(fc)
    o, t, h = org(fc, s)
    run(fapp, 5)
    r = fc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "shop"}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"]
    run(fapp)
    api = fc.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    base = "/" + api["url"].split("://", 1)[1].split("/", 1)[1]
    return {"s": s, "o": o, "t": t, "h": h, "pid": pid, "base": base, "service": {"apikey": api["service_role_key"]}}


def fp(pid, rest=""):
    return f"/strata/v1/projects/{pid}/fivetran{rest}"


def sql(c, w, query):
    r = c.post(f"{w['base']}/pg/v1/query", json={"query": query}, headers=w["service"])
    assert r.status_code == 200, r.text
    return r.json()


def connect(c, w, ft):
    r = c.put(fp(w["pid"]), json={"api_key": ft.key, "api_secret": ft.secret}, headers=w["h"])
    assert r.status_code == 200, r.text
    return r.json()


def endpoint_on(c, w):
    r = c.post(f"/strata/v1/projects/{w['pid']}/pg-endpoint:enable", headers=w["h"])
    assert r.status_code == 200, r.text
    return r.json()


def secret_of(app, ref, tenant):
    from control_plane.crypto import read_secret

    with app.state.platform.sessions() as db:
        return read_secret(db, app.state.platform.vault, ref, tenant_id=tenant)


def everything_said(app, c, w) -> str:
    """Every audit entry, log entry and console reply about the project, as text."""
    with app.state.platform.sessions() as db:
        out = json.dumps([a.details for a in db.scalars(select(AuditEvent))], default=str)
        out += json.dumps([[e.message, e.attrs] for e in db.scalars(select(LogEntry))], default=str)
    out += c.get(fp(w["pid"]), headers=w["h"]).text + c.get(f"/strata/v1/projects/{w['pid']}/pipelines", headers=w["h"]).text
    return out


# ---- unit -----------------------------------------------------------------------------------------------

def test_only_fivetrans_host_and_fivetran_shaped_ids(ft):
    """TM-FIVETRAN-3: no request forgery: the host is fixed and IDs can't carry a path."""
    api = C.Api(ft.key, ft.secret)
    for bad in ("../../admin", "x/y", "a?b=c", "", "id with space", "a" * 65):
        with pytest.raises(Exception):
            api.connection(bad)
    api.groups()
    assert {c["host"] for c in ft.calls} == {"api.fivetran.com"}
    assert ft.calls[-1]["headers"]["Authorization"].startswith("Basic ")


def test_fivetrans_messages_never_echo_the_key_or_secret(ft):
    ft.fail_next = (400, f"bad request for {ft.key} / {ft.secret}")
    with pytest.raises(Exception) as e:
        C.Api(ft.key, ft.secret).groups()
    assert ft.key not in str(e.value) and ft.secret not in str(e.value) and "[REDACTED]" in str(e.value)


# ---- the account ----------------------------------------------------------------------------------------

@needs_pg
def test_connecting_checks_the_key_and_keeps_it_write_only(fc, fapp, world, ft):
    r = fc.put(fp(world["pid"]), json={"api_key": ft.key, "api_secret": "wrong-secret-xx"}, headers=world["h"])
    assert r.status_code == 403 and "refused the API key" in r.json()["error"]["message"]
    st = connect(fc, world, ft)
    assert st["account"]["api_key_hint"] == ft.key[-4:] and st["groups"][0]["id"] == "warehouse_main"
    said = everything_said(fapp, fc, world)
    assert ft.secret not in said and ft.key not in said
    with fapp.state.platform.sessions() as db:
        row = db.get(StrataFivetran, world["pid"])
        assert ft.secret not in json.dumps({"d": row.destination, "s": row.source, "r": row.secret_ref})
    # Viewers see the account, not its key; only owners change it.
    assert fc.delete(fp(world["pid"]), headers=world["h"]).status_code == 200
    assert fc.get(fp(world["pid"]), headers=world["h"]).json()["account"] is None


# ---- Strata as a Fivetran destination ------------------------------------------------------------------------

@needs_pg
def test_strata_as_a_destination_with_a_loader_that_can_only_make_its_own_schemas(fc, fapp, world, ft):
    """TM-FIVETRAN-1: the loader creates schemas of its own and temporary tables; it reads no table
    of the project's, can't become the owner, and reaches no other database."""
    connect(fc, world, ft)
    r = fc.post(fp(world["pid"], "/destination"), json={}, headers=world["h"])
    assert r.status_code == 409 and "Postgres endpoint" in r.json()["error"]["message"]
    endpoint_on(fc, world)
    sql(fc, world, "create table secrets_of_the_app (id int primary key, v text); insert into secrets_of_the_app values (1, 'x')")
    r = fc.post(fp(world["pid"], "/destination"), json={"region": "GCP_US_EAST4"}, headers=world["h"])
    assert r.status_code == 200, r.text
    dest = r.json()["account"]["destination"]
    assert dest["tests_passed"], dest["setup_tests"]
    assert dest["role"].endswith("_ft_load") and "password_ref" not in dest
    post = next(c for c in ft.calls if c["method"] == "POST" and c["path"] == "/v1/destinations")
    assert post["body"]["service"] == "postgres_warehouse" and post["headers"]["Accept"] == C.V2
    cfg = post["body"]["config"]
    assert set(cfg) == {"host", "port", "database", "user", "password", "connection_type"}
    assert cfg["user"] == dest["role"] and cfg["connection_type"] == "Directly"
    # Fivetran's addresses for the region are on the allow-list now.
    with fapp.state.platform.sessions() as db:
        assert "fivetran:GCP_US_EAST4" in db.get(StrataPgEndpoint, world["pid"]).presets
        pw = secret_of(fapp, db.get(StrataFivetran, world["pid"]).destination["password_ref"], world["o"]["id"])
    assert pw == cfg["password"] and pw not in everything_said(fapp, fc, world)
    kw = {"host": cfg["host"], "port": cfg["port"], "dbname": cfg["database"], "user": cfg["user"], "password": pw}
    with psycopg.connect(**kw, autocommit=True) as c:
        c.execute("CREATE SCHEMA hubspot")
        c.execute("CREATE TABLE hubspot.contacts (id int)")
        c.execute("INSERT INTO hubspot.contacts VALUES (1)")
        # ...nor name a schema after the owner role ("$user" in the owner's search_path: its functions
        # would run as the owner) or another of the project's roles.
        for bad in ("SELECT * FROM public.secrets_of_the_app", "CREATE TABLE public.x (a int)",
                    "SELECT * FROM auth.users", f'SET ROLE "{cfg["user"][:-8]}"',
                    f'CREATE SCHEMA "{cfg["user"][:-8]}"', f'CREATE SCHEMA "{cfg["user"][:-8]}_authenticated"'):
            with pytest.raises(psycopg.Error):
                c.execute(bad)
    (su, repl, inherit), = psycopg.connect(MERCURY_URL, autocommit=True).execute(
        "SELECT rolsuper, rolreplication, rolinherit FROM pg_roles WHERE rolname = %s", (cfg["user"],)).fetchall()
    assert not su and not repl and not inherit
    # Removing it deletes the destination in Fivetran and the login; the loaded data stays the project's.
    r = fc.delete(fp(world["pid"], "/destination"), headers=world["h"])
    assert r.status_code == 200, r.text
    assert not ft.destinations and r.json()["account"]["destination"] is None
    assert sql(fc, world, "select count(*) from hubspot.contacts")["rows"] == [[1]]
    assert not psycopg.connect(MERCURY_URL, autocommit=True).execute(
        "SELECT 1 FROM pg_roles WHERE rolname = %s", (cfg["user"],)).fetchall()


# ---- Strata as a Fivetran source ---------------------------------------------------------------------------

@needs_pg
def test_replicating_chosen_tables_query_based_with_a_read_only_login(fc, fapp, world, ft):
    """TM-FIVETRAN-2: the reader sees the chosen tables only, can't write, isn't a replication role;
    the connection uses QUERY_BASED (no slot, no publication on the shared engine)."""
    connect(fc, world, ft)
    endpoint_on(fc, world)
    sql(fc, world, "create table orders (id int primary key, total int); insert into orders values (1, 10), (2, 20)")
    sql(fc, world, "alter table orders enable row level security")
    sql(fc, world, "create table private (id int primary key)")
    body = {"group_id": "warehouse_main", "tables": [{"schema": "public", "name": "orders"}], "schedule": "hourly"}
    assert fc.post(fp(world["pid"], "/source"), json={**body, "schedule": "15m"}, headers=world["h"]).status_code == 429
    assert fc.post(fp(world["pid"], "/source"), json={**body, "group_id": "../x"}, headers=world["h"]).status_code == 422
    r = fc.post(fp(world["pid"], "/source"), json={**body, "schedule": "daily"}, headers=world["h"])
    assert r.status_code == 201, r.text
    src = r.json()["account"]["source"]
    assert src["update_method"] == "QUERY_BASED" and src["connection_id"] in ft.connections
    post = next(c for c in ft.calls if c["method"] == "POST" and c["path"] == "/v1/connections")
    cfg = post["body"]["config"]
    assert post["body"]["service"] == "postgres" and post["body"]["sync_frequency"] == 1440
    assert cfg["update_method"] == "QUERY_BASED" and "replication_slot" not in cfg and "publication_name" not in cfg
    with fapp.state.platform.sessions() as db:
        pw = secret_of(fapp, db.get(StrataFivetran, world["pid"]).source["password_ref"], world["o"]["id"])
    kw = {"host": cfg["host"], "port": cfg["port"], "dbname": cfg["database"], "user": cfg["user"], "password": pw}
    with psycopg.connect(**kw) as c:
        assert c.execute("SELECT count(*) FROM public.orders").fetchone()[0] == 2  # every row, past RLS
        assert c.execute("SELECT xmin::text FROM public.orders LIMIT 1").fetchone()[0]  # what QUERY_BASED reads
        for bad in ("SELECT * FROM public.private", "INSERT INTO public.orders VALUES (3, 1)", "SELECT * FROM auth.users"):
            with pytest.raises(psycopg.Error):
                c.execute(bad)
            c.rollback()
    adm = psycopg.connect(MERCURY_URL, autocommit=True)
    (repl,), = adm.execute("SELECT rolreplication FROM pg_roles WHERE rolname = %s", (cfg["user"],)).fetchall()
    assert not repl
    adm.close()
    # The pipeline node shows Fivetran's status; Sync now runs and waits for Fivetran.
    ov = fc.get(f"/strata/v1/projects/{world['pid']}/pipelines", headers=world["h"]).json()
    node = next(p for p in ov["items"] if p["destination_kind"] == "fivetran")
    assert node["destination"]["connection_id"] == src["connection_id"]
    assert ov["fivetran"]["source"]["status"]["setup_state"] == "connected"
    r = fc.post(fp(world["pid"], "/source:sync"), headers=world["h"])
    assert r.status_code == 202, r.text
    run(fapp, 60)
    got = fc.get(f"/strata/v1/projects/{world['pid']}/pipelines/{node['id']}", headers=world["h"]).json()
    assert got["pipeline"]["last_run"]["status"] == "succeeded", got
    assert any(c["path"].endswith("/force") for c in ft.calls)
    # Choosing more tables grants them, and only them.
    r = fc.patch(f"/strata/v1/projects/{world['pid']}/pipelines/{node['id']}", headers=world["h"],
                 json={"tables": [{"schema": "public", "name": "private"}]})
    assert r.status_code == 200, r.text
    with psycopg.connect(**kw) as c:
        c.execute("SELECT * FROM public.private")
        with pytest.raises(psycopg.Error):
            c.execute("SELECT * FROM public.orders")
    # Rotate: Fivetran gets the new password, the old one stops working.
    r = fc.post(fp(world["pid"], "/source:rotate"), headers=world["h"])
    assert r.status_code == 200, r.text
    new = ft.connections[src["connection_id"]]["config"]["password"]
    assert new != pw
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(**kw).close()
    psycopg.connect(**{**kw, "password": new}).close()
    # The account can't be forgotten while replication exists; removing it removes everything.
    assert fc.delete(fp(world["pid"]), headers=world["h"]).status_code == 409
    assert fc.delete(fp(world["pid"], "/source"), headers=world["h"]).status_code == 200
    assert not ft.connections
    with fapp.state.platform.sessions() as db:
        assert not db.scalars(select(StrataPipeline).where(StrataPipeline.project_id == world["pid"])).all()
    assert new not in everything_said(fapp, fc, world)


@needs_pg
def test_turning_the_endpoint_off_cuts_fivetran_off_too(fc, fapp, world, ft):
    from control_plane.strata.pipelines import pooler as PO

    connect(fc, world, ft)
    endpoint_on(fc, world)
    fc.put(f"/strata/v1/projects/{world['pid']}/pg-endpoint/allow-list", headers=world["h"], json={"cidrs": [{"cidr": "8.8.8.8"}]})
    assert fc.post(fp(world["pid"], "/destination"), json={}, headers=world["h"]).status_code == 200
    with fapp.state.platform.sessions() as db:
        role = db.get(StrataFivetran, world["pid"]).destination["role"]
        assert any(role in ln for ln in PO.current_rules(db))
    fc.post(f"/strata/v1/projects/{world['pid']}/pg-endpoint:disable", headers=world["h"])
    with fapp.state.platform.sessions() as db:
        assert not any(role in ln for ln in PO.current_rules(db))
