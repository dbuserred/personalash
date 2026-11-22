import pytest
from fastapi.testclient import TestClient

from control_plane import create_app
from control_plane.config import Settings
from control_plane.provisioner import InMemoryProvisioner

ADMIN = "test-admin-token"


@pytest.fixture
def provisioner():
    return InMemoryProvisioner()


@pytest.fixture
def app(provisioner):
    settings = Settings(database_url="sqlite://", admin_token=ADMIN, reconcile_interval=0,
                        max_attempts=3, backoff_base=0)
    return create_app(settings, provisioner)


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


@pytest.fixture
def reconcile(app):
    return app.state.reconciler.run_until_idle


def auth(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin():
    return auth(ADMIN)


@pytest.fixture
def make_tenant(client, admin):
    def _make(slug="acme", plan="pro"):
        r = client.post("/v1/tenants", json={"slug": slug, "display_name": slug.title(), "plan": plan},
                        headers=admin)
        assert r.status_code == 201, r.text
        body = r.json()
        return body["tenant"]["id"], auth(body["owner_api_key"])
    return _make
