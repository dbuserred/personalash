"""The demo tour (demo/tour.py) against a live control plane on real Postgres, so the demo keeps
working as the API changes. `demo/demo.sh ci` runs the same tour against the Docker Compose stack."""
import dataclasses
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

from control_plane import create_app
from tests.conftest import ADMIN

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(not os.environ.get("CP_TEST_MERCURY_URL"),
                                reason="the tour connects to real Postgres (CP_TEST_MERCURY_URL)")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Live:
    """The control plane on a real port with its controller running; can be stopped and started
    again on the same port, as `docker compose stop/start` does in the demo."""

    def __init__(self, settings):
        self.settings, self.port = settings, _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.server = self.thread = None

    def start(self):
        import uvicorn

        app = create_app(self.settings)
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        for _ in range(400):
            try:
                httpx.get(self.url + "/healthz", timeout=1)
                return
            except httpx.TransportError:
                time.sleep(0.05)
        raise AssertionError("server did not start")

    def stop(self):
        self.server.should_exit = True
        self.thread.join(15)


@pytest.fixture
def live(settings, tmp_path):
    from tests.servers import FakeVaultDev

    db = settings.database_url if settings.database_url != "sqlite://" else f"sqlite:///{tmp_path / 'demo.db'}"
    s = dataclasses.replace(settings, database_url=db, controller_interval=0.1, key_check_interval_s=1,
                            allow_private_webhooks=True)
    srv, vault = Live(s), FakeVaultDev()
    srv.start()
    yield srv, vault
    srv.stop()
    vault.close()


def _tour(srv, vault, tmp_path, *chapters):
    env = {**os.environ, "CP_URL": srv.url, "CP_ADMIN_TOKEN": ADMIN, "VAULT_ADDR": vault.url,
           "VAULT_TOKEN": vault.root, "DEMO_STATE": str(tmp_path / "tour.json"), "PYTHONPATH": str(ROOT),
           "NO_COLOR": "1"}
    r = subprocess.run([sys.executable, str(ROOT / "demo" / "tour.py"), "--auto", *chapters], env=env,
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


def test_the_whole_tour_passes(live, tmp_path):
    srv, vault = live
    out = _tour(srv, vault, tmp_path)
    assert "Every check passed." in out
    for marker in ("first SQL result", "production is untouched", "resumed and queried",
                   "customer_key_unavailable", "every invoice is back", "500 from the backup + 25 replayed",
                   "launch-ready", "the customer sees the pending step: vector: start",
                   "Vector runs on the existing EC allocation", "EC allocation charged once"):
        assert marker in out, out


def test_the_data_plane_serves_while_the_control_plane_is_stopped(live, tmp_path):
    srv, vault = live
    _tour(srv, vault, tmp_path, "outage-prep")
    srv.stop()
    out = _tour(srv, vault, tmp_path, "outage-check")
    assert "down" in out and "keeps reading and writing" in out
    srv.start()
    assert "management works again" in _tour(srv, vault, tmp_path, "outage-after")
