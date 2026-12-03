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
def _password_cost(request, monkeypatch):
    """Production's scrypt cost (control_plane/strata/tokens.py: N=2^17, 128 MiB and about 0.4 s a
    hash) would make the suite's many sign-ups several times slower, so tests hash at N=2^12 unless
    marked `production_password_cost` (the tests of the cost itself and of rehashing). A stored hash
    names its parameters, so both verify the same way."""
    if not request.node.get_closest_marker("production_password_cost"):
        from control_plane.strata import tokens

        monkeypatch.setattr(tokens, "_N", 2 ** 12)
    yield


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


@pytest.fixture(autouse=True)
def _sandbox_worker(request, tmp_path, tmp_path_factory, monkeypatch):
    """With CP_TEST_SANDBOX set, a sandbox worker for this test, and the API and controller sending
    analytics runners and dbt runs to it (tests/sandbox_worker.py). Unset: they run locally."""
    from tests import sandbox_worker

    if not sandbox_worker.MODE or request.node.get_closest_marker("local_sandbox"):
        monkeypatch.delenv("CP_SANDBOX_URL", raising=False)
        monkeypatch.delenv("CP_SANDBOX_DBT_URL", raising=False)
        yield None
        return
    # As deployed: analytics on one worker, dbt on another that mounts no sessions.
    w = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), sandbox_worker.MODE, kind="analytics")
    d = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), sandbox_worker.MODE, kind="dbt")
    monkeypatch.setenv("CP_SANDBOX_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_TOKEN", w.token)
    monkeypatch.setenv("CP_SANDBOX_DBT_URL", d.url)
    monkeypatch.setenv("CP_SANDBOX_DBT_TOKEN", d.token)
    try:
        yield w
    finally:
        w.stop()
        d.stop()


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


# ---- shards: CI splits the suite across parallel jobs (CP_TEST_SHARD="k/n") ------------------------------------------

_DURATIONS = os.path.join(os.path.dirname(__file__), "durations.json")


def pytest_collection_modifyitems(config, items):
    """With CP_TEST_SHARD="k/n" (k from 1), run only the k-th of n shards. Whole test files go to a
    shard (a file's fixtures and databases stay together), balanced by each file's recorded run time
    (tests/durations.json; a file not in it counts as the average). Every file lands in exactly one
    shard, so the n jobs together run the whole suite."""
    spec = os.environ.get("CP_TEST_SHARD")
    if not spec:
        return
    import json

    k, n = (int(x) for x in spec.split("/"))
    if not 1 <= k <= n:
        raise pytest.UsageError(f"CP_TEST_SHARD={spec!r}: want k/n with 1 <= k <= n")
    files = sorted({item.nodeid.split("::")[0] for item in items})
    try:
        with open(_DURATIONS) as f:
            known = json.load(f)
    except (OSError, ValueError):
        known = {}
    avg = (sum(known.values()) / len(known)) if known else 1.0
    load, owner = [0.0] * n, {}
    for path in sorted(files, key=lambda p: (-known.get(p, avg), p)):  # longest first, onto the lightest
        i = min(range(n), key=lambda j: (load[j], j))
        owner[path] = i
        load[i] += known.get(path, avg)
    keep = [item for item in items if owner[item.nodeid.split("::")[0]] == k - 1]
    drop = [item for item in items if owner[item.nodeid.split("::")[0]] != k - 1]
    if drop:
        config.hook.pytest_deselected(items=drop)
    items[:] = keep


_run_times: dict[str, float] = {}


def pytest_runtest_logreport(report):
    if os.environ.get("CP_TEST_RECORD_DURATIONS"):
        path = report.nodeid.split("::")[0]
        _run_times[path] = _run_times.get(path, 0.0) + report.duration


def pytest_sessionfinish(session):
    """CP_TEST_RECORD_DURATIONS=1 rewrites tests/durations.json from this run (each file's seconds)."""
    if os.environ.get("CP_TEST_RECORD_DURATIONS") and _run_times:
        import json

        with open(_DURATIONS, "w") as f:
            json.dump({p: round(s, 1) for p, s in sorted(_run_times.items())}, f, indent=0, sort_keys=True)
            f.write("\n")
