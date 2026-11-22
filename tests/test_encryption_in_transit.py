"""Encryption in transit (CMP-01): the API serves TLS, and Postgres connections can be required to
use it."""
import datetime as dt
import os
import socket
import ssl
import subprocess
import sys
import time

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from control_plane.db import make_engine
from tests.conftest import MASTER_KEY, MERCURY_URL


def _cert(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    import ipaddress

    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    c, k = tmp_path / "cert.pem", tmp_path / "key.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return c, k


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_the_api_serves_tls(tmp_path):
    cert, key = _cert(tmp_path)
    port = _free_port()
    env = {**os.environ, "CP_ADMIN_TOKEN": "t", "CP_MASTER_KEY": MASTER_KEY, "CP_TLS_CERT": str(cert),
           "CP_TLS_KEY": str(key), "CP_HOST": "127.0.0.1", "CP_PORT": str(port), "CP_CONTROLLER_INTERVAL": "0",
           "CP_DATABASE_URL": f"sqlite:///{tmp_path / 'cp.db'}", "CP_DATA_DIR": str(tmp_path / "data")}
    env.pop("CP_MERCURY_ADMIN_URL", None)
    proc = subprocess.Popen([sys.executable, "-m", "control_plane", "serve"], env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                r = httpx.get(f"https://127.0.0.1:{port}/healthz", verify=ssl.create_default_context(cafile=str(cert)),
                              timeout=1)
                break
            except httpx.TransportError:
                time.sleep(0.1)
        assert r.status_code == 200 and r.json()["status"] == "ok"
        with pytest.raises(httpx.TransportError):  # nothing in the clear
            httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=2).raise_for_status()
    finally:
        proc.terminate()
        proc.wait(10)


def test_postgres_connections_can_be_required_to_use_tls():
    if not MERCURY_URL:
        pytest.skip("needs Postgres (set CP_TEST_MERCURY_URL)")
    url = MERCURY_URL.replace("postgresql://", "postgresql+psycopg://")
    with make_engine(url).connect() as c:
        server_tls = c.exec_driver_sql("SHOW ssl").scalar() == "on"
    eng = make_engine(url, require_tls=True)
    try:
        if server_tls:
            with eng.connect() as c:
                assert c.exec_driver_sql("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()").scalar() is True
        else:
            with pytest.raises(Exception, match="SSL|ssl"):  # refused, never used in the clear
                eng.connect()
    finally:
        eng.dispose()


def test_mercury_uses_tls_end_to_end_when_required(settings):
    """Admin, endpoint, dump and restore connections, and the credentials customers get, all use TLS."""
    if not MERCURY_URL:
        pytest.skip("needs Postgres (set CP_TEST_MERCURY_URL)")
    import dataclasses
    import uuid

    import psycopg
    from fastapi.testclient import TestClient

    from control_plane import create_app
    from tests.conftest import Dev

    with psycopg.connect(MERCURY_URL) as c:
        if c.execute("SHOW ssl").fetchone()[0] != "on":
            pytest.skip("the Postgres server offers no TLS")
    app = create_app(dataclasses.replace(settings, require_db_tls=True))
    with TestClient(app) as client:
        r = client.post("/v1/signup", json={"email": f"{uuid.uuid4().hex[:6]}@example.com", "name": "T"},
                        headers={"Idempotency-Key": uuid.uuid4().hex})
        dev = Dev(client, r.json())
        app.state.controller.run_until_idle(200)
        pid, _ = dev.create_project(run=lambda: app.state.controller.run_until_idle(200))
        ep = dev.one(pid, "endpoint")
        uri = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=dev.h).json()[
            "connection_uri"]
        assert uri.endswith("?sslmode=require")
        with psycopg.connect(uri) as c:
            assert c.pgconn.ssl_in_use and c.execute("SELECT 1").fetchone() == (1,)
        br = dev.one(pid, "branch")
        b = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=dev.h).json()
        app.state.controller.run_until_idle(200)
        assert dev.op(b["operation"]["id"])["state"] == "succeeded"
