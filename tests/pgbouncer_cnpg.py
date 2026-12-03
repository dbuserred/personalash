"""A local PgBouncer configured the way CloudNativePG 1.30 configures a Pooler, for the tests that go
through one (tests/test_strata_pg_endpoint_isolation.py, tests/test_strata_pg_read_pooler.py).

What CloudNativePG (v1.30.2, pkg/management/pgbouncer/config/config.go) writes into pgbouncer.ini,
and so what these tests must exercise: `* = host=...` (every database the client names), auth_type
hba with `local pgbouncer pgbouncer peer`, the controller's rules, then its own md5 catch-all rules
(md5 means SCRAM for a SCRAM verifier), auth_user + auth_query with `auth_dbname = postgres` (since
1.28; 1.25 set none, and the auth query ran in the database the client asked for): the lookup runs in
`postgres`, as the platform's `cp_pooler_auth`, client TLS `prefer` with a server certificate
(pg_hba's leading hostnossl rejects are what require TLS), ignore_startup_parameters starting with
its own `extra_float_digits,options`, log_stats 0, and the Pooler's parameters (deploy/aws/
pg_endpoint.py PARAMETERS). Not here: TLS to the server (verify-ca against the cluster's CA; the test
server has no TLS) and the admin console's unix socket.
"""
from __future__ import annotations

import datetime
import importlib.util
import ipaddress
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parents[1]
PGBOUNCER = shutil.which("pgbouncer") or ("/usr/sbin/pgbouncer" if os.path.exists("/usr/sbin/pgbouncer") else "")
# What CloudNativePG writes before and after the controller's rules (pgbouncerHBAFileTemplateString).
HBA_FIRST = ["local pgbouncer pgbouncer peer"]
CATCH_ALL = ["host all all 0.0.0.0/0 md5", "host all all ::/0 md5"]
AUTH_DBNAME = "postgres"   # apiv1.PoolerAuthDBName: every Pooler's auth_query runs there


def deploy_module():
    spec = importlib.util.spec_from_file_location("pg_endpoint_deploy", ROOT / "deploy/aws/pg_endpoint.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def server_certificate(directory: Path, name: str) -> None:
    """tls.key and a self-signed tls.crt (its own CA) for `name`, valid for localhost and 127.0.0.1."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    (directory / "tls.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                          serialization.NoEncryption()))
    (directory / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class CnpgBouncer:
    """PgBouncer as CloudNativePG writes it for a Pooler (see the module's docstring), in front of the
    server at `server_port` (the primary, or a standby for the read Pooler). `extra` overrides
    parameters (a shorter server_idle_timeout, say). The auth user's password goes in a file
    (userlist.txt), never on a command line."""

    def __init__(self, auth_user: str, auth_password: str, rules: list[str], server_port: int,
                 port: int | None = None, extra: dict | None = None, name: str = "engine-pooler-tx"):
        self.dir = Path(tempfile.mkdtemp(prefix="pg-cnpg-bouncer-", dir="/tmp"))
        self.port = port or free_port()
        server_certificate(self.dir, name)
        m = deploy_module()
        lines = ["[databases]", f"* = host=127.0.0.1 port={server_port}", "[pgbouncer]",
                 "listen_addr = 127.0.0.1", f"listen_port = {self.port}", "unix_socket_dir =",
                 "auth_type = hba", f"auth_hba_file = {self.dir}/pg_hba.conf", f"auth_file = {self.dir}/userlist.txt",
                 f"auth_user = {auth_user}", f"auth_query = {m.AUTH_QUERY}", f"auth_dbname = {AUTH_DBNAME}",
                 "pool_mode = transaction", "client_tls_sslmode = prefer", "log_stats = 0", "admin_users = pgbouncer",
                 f"client_tls_key_file = {self.dir}/tls.key", f"client_tls_cert_file = {self.dir}/tls.crt",
                 "ignore_startup_parameters = extra_float_digits,options",
                 f"logfile = {self.dir}/pgbouncer.log", f"pidfile = {self.dir}/pgbouncer.pid"]
        params = dict(m.PARAMETERS)
        params.update(extra or {})
        assert "auth_dbname" not in params  # CloudNativePG's own; refused as a Pooler parameter
        lines += [f"{k} = {v}" for k, v in params.items()]
        (self.dir / "pgbouncer.ini").write_text("\n".join(lines) + "\n")
        (self.dir / "userlist.txt").write_text(f'"{auth_user}" "{auth_password}"\n')
        self.hba(rules, reload=False)
        os.chmod(self.dir, 0o755)
        for f in self.dir.iterdir():
            os.chmod(f, 0o600 if f.name != "tls.crt" else 0o644)
        cmd = [PGBOUNCER, str(self.dir / "pgbouncer.ini")]
        if os.geteuid() == 0:  # PgBouncer refuses to run as root
            subprocess.run(["chown", "-R", "postgres", str(self.dir)], check=True)
            cmd = ["runuser", "-u", "postgres", "--"] + cmd
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while True:
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    break
            if time.monotonic() > deadline or self.proc.poll() is not None:
                log = self.log()
                self.close()  # no directory (with the auth user's password file) left behind
                raise AssertionError(f"PgBouncer didn't start: {log}")
            time.sleep(0.05)

    @property
    def ca_file(self) -> str:
        return str(self.dir / "tls.crt")

    def hba(self, rules: list[str], reload: bool = True) -> None:
        # CloudNativePG's admin line, the rules the controller writes, then the catch-all rules it appends.
        (self.dir / "pg_hba.conf").write_text("\n".join(HBA_FIRST + rules + CATCH_ALL) + "\n")
        if reload:
            os.kill(int((self.dir / "pgbouncer.pid").read_text().strip()), signal.SIGHUP)  # CloudNativePG reloads
            time.sleep(0.5)

    def log(self) -> str:
        try:
            return (self.dir / "pgbouncer.log").read_text()[-4000:]
        except OSError:
            return ""

    def connect(self, user, password, database, sslmode="require", **kw):
        return psycopg.connect(host="127.0.0.1", port=self.port, dbname=database, user=user, password=password,
                               sslmode=sslmode, connect_timeout=5, **kw)

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)
