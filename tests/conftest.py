import os
import uuid
from datetime import timedelta

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from control_plane import clock, create_app
from control_plane.config import Settings

ADMIN = "test-admin-token"
MASTER_KEY = Fernet.generate_key().decode()
# Real Postgres for Mercury when available (CI provides one); otherwise the simulation.
MERCURY_URL = os.environ.get("CP_TEST_MERCURY_URL", "")
# The control plane's own metadata store on Postgres instead of SQLite (reset before each test).
DATABASE_URL = os.environ.get("CP_TEST_DATABASE_URL", "")


def auth(token, client="api", **extra):
    return {"Authorization": f"Bearer {token}", "X-Client": client, **extra}


@pytest.fixture(autouse=True)
def _clock():
    clock.reset()
    yield
    clock.reset()


@pytest.fixture
def away_from_month_end():
    """For a test that moves the clock and then reads "this month's" usage or invoice: started in
    the last days of a month it crossed into the next and failed (30 November). Such a test starts
    on the 2nd of the next month instead. Only where asked: tests that check tokens or the
    database's own clock against real time break when the clock is moved before they start."""
    now = clock.now()
    if now.day >= 25:
        first_next = (now.replace(day=1) + timedelta(days=32)).replace(day=2, hour=1, minute=0, second=0,
                                                                        microsecond=0)
        clock.advance((first_next - now).total_seconds())


@pytest.fixture(autouse=True)
def _close_apps(monkeypatch):
    """Every app a test creates releases its connection pools afterwards, so a long run doesn't
    exhaust the database's connection slots."""
    import control_plane.app as app_module

    made = []
    real = app_module.create_app

    def tracking(*args, **kwargs):
        app = real(*args, **kwargs)
        made.append(app)
        return app

    monkeypatch.setattr(app_module, "create_app", tracking)
    yield
    for app in made:
        app.state.close()


@pytest.fixture
def settings(tmp_path):
    if DATABASE_URL:
        from sqlalchemy import text

        from control_plane.db import make_engine

        eng = make_engine(DATABASE_URL)
        with eng.begin() as conn:
            conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
        eng.dispose()
    return Settings(database_url=DATABASE_URL or "sqlite://", admin_token=ADMIN, controller_interval=0, sweep_every_s=0, meter_every_s=0, flush_interval_s=0, max_attempts=3,
                    backoff_base=0, data_dir=str(tmp_path / "data"), master_key=MASTER_KEY,
                    mercury_admin_url=MERCURY_URL, capacity_units=1000, anon_burst=100_000)


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


@pytest.fixture
def platform(app):
    return app.state.platform


@pytest.fixture
def run(app):
    """Drive the controller until no work is immediately due."""
    def _run(passes: int = 200):
        app.state.controller.run_until_idle(passes)
    return _run


@pytest.fixture
def admin():
    return auth(ADMIN)


class Dev:
    """A signed-up developer: tenant, user token, default workspace."""

    def __init__(self, client, body):
        self.client = client
        self.tenant_id = body["tenant"]["id"]
        self.user_id = body["user"]["id"]
        self.workspace_id = body["workspace"]["id"]
        self.token = body["token"]
        self.h = auth(self.token)
        self.signup = body

    def headers(self, client="api", key=None):
        h = auth(self.token, client)
        if key:
            h["Idempotency-Key"] = key
        return h

    def create_project(self, name="app", run=None, **kw):
        r = self.client.post("/v1/projects", json={"workspace_id": self.workspace_id, "name": name, **kw},
                             headers=self.headers(key=uuid.uuid4().hex))
        assert r.status_code == 202, r.text
        if run:
            run()
        return r.json()["project"]["id"], r.json()["operation"]["id"]

    def resources(self, pid, **params):
        return self.client.get(f"/v1/projects/{pid}/resources", params=params, headers=self.h).json()["items"]

    def one(self, pid, kind, name=None):
        items = [r for r in self.resources(pid, kind=kind) if name is None or r["name"] == name]
        assert items, f"no {kind} {name}"
        return items[0]

    def verify(self, platform):
        """Mark the account's email verified, as following the emailed link does (FIN-03)."""
        from control_plane.models import Tenant

        with platform.sessions() as db:
            db.get(Tenant, self.tenant_id).verified = True
            db.commit()
        return self

    def op(self, op_id):
        return self.client.get(f"/v1/operations/{op_id}", headers=self.h).json()


@pytest.fixture
def signup(client, run):
    def _signup(email=None, name="Dev", **kw):
        email = email or f"dev-{uuid.uuid4().hex[:6]}@example.com"
        r = client.post("/v1/signup", json={"email": email, "name": name, **kw},
                        headers={"Idempotency-Key": uuid.uuid4().hex})
        assert r.status_code == 202, r.text
        run()
        return Dev(client, r.json())
    return _signup


@pytest.fixture
def dev(signup):
    return signup()


@pytest.fixture
def paid_tenant(client, admin, run):
    def _make(slug=None, plan="payg", **kw):
        slug = slug or f"corp-{uuid.uuid4().hex[:6]}"
        r = client.post("/v1/tenants", json={"slug": slug, "name": slug, "home_region": "us-east-1", "plan": plan,
                                             "admin_email": f"admin@{slug}.example", **kw}, headers=admin)
        assert r.status_code == 202, r.text
        run()
        return Dev(client, r.json())
    return _make
