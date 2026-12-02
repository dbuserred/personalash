"""Regression tests for the findings of the security review (docs/security-review.md). Each test
reproduced its finding before the fix."""
import uuid

import pytest


def _endpoints(client, dev, run, mode="read_only"):
    pid, _ = dev.create_project(run=run)
    br = dev.one(pid, "branch", "main")
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "endpoint", "name": "ro", "parent_id": br["id"],
        "spec": {"mode": mode, "max_cu": 1}})
    assert r.status_code == 202, r.text
    run()
    reveal = lambda ep: client.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal",  # noqa: E731
                                    headers=dev.h).json()["connection_uri"]
    return pid, reveal(r.json()["resource"]["id"]), reveal(dev.one(pid, "endpoint", "main-rw")["id"])


# ---- SR-1: a read-only endpoint could read every database on the engine's server -----------------

def test_read_only_endpoint_reads_only_its_own_database(client, signup, run, platform):
    """pg_read_all_data covers the whole server: any database that lets PUBLIC connect (the
    server's `postgres` database, or a control plane store sharing the server) was readable."""
    m = platform.registry.get("mercury")
    if not m.real:
        pytest.skip("needs the Postgres backend (CP_TEST_MERCURY_URL)")
    psycopg = pytest.importorskip("psycopg")
    secret = f"t_{uuid.uuid4().hex[:8]}"
    m.backend._run(f"CREATE TABLE {secret} (v text)", dbname="postgres")
    m.backend._run(f"INSERT INTO {secret} VALUES ('not yours')", dbname="postgres")
    try:
        _, ro, rw = _endpoints(client, signup(), run)
        base = ro.rsplit("/", 1)[0].split("?")[0]
        # PUBLIC may no longer even connect to `postgres` (the engine's cluster hardening,
        # TM-DATAPLANE-10), so there is nothing there it could read.
        with pytest.raises(psycopg.OperationalError, match="permission denied for database"):
            psycopg.connect(f"{base}/postgres").close()
        # Its own database: what exists now and what the owner creates later.
        with psycopg.connect(rw) as c:
            c.execute("CREATE TABLE later (v text)")
            c.execute("INSERT INTO later VALUES ('mine')")
            c.execute("CREATE SCHEMA app")
            c.execute("CREATE TABLE app.items (v text)")
            c.execute("INSERT INTO app.items VALUES ('also mine')")
        with psycopg.connect(ro) as c:
            assert c.execute("SELECT v FROM later").fetchone() == ("mine",)
            assert c.execute("SELECT v FROM app.items").fetchone() == ("also mine",)
            with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
                c.execute("INSERT INTO later VALUES ('no')")
    finally:
        m.backend._run(f"DROP TABLE IF EXISTS {secret}", dbname="postgres")


# ---- identity ------------------------------------------------------------------------------------------------

from tests.conftest import ADMIN, auth  # noqa: E402
from tests.test_agents_mcp import _exchange, _setup_agent  # noqa: E402


def test_token_exchange_refuses_an_expired_subject_token(client, dev):
    """SR-2: the exchange checked only revocation, so an expired API token bought a fresh one."""
    from control_plane import clock

    short = client.post("/v1/me/tokens", json={"name": "ci", "ttl_s": 60}, headers=dev.h).json()["token"]
    assert client.post("/v1/oauth/token", json={"subject_token": short}).status_code == 200
    clock.advance(61)
    assert client.get("/v1/whoami", headers=auth(short)).status_code == 401
    assert client.post("/v1/oauth/token", json={"subject_token": short}).status_code == 401


def test_chosen_token_names_cannot_impersonate_platform_issued_ones(client, dev):
    """SR-4: a token named "sso" passed for an SSO session once a tenant enforced SSO."""
    for name in ("sso", "git", "signup", "invite", "session"):
        r = client.post("/v1/me/tokens", json={"name": name}, headers=dev.h)
        assert r.status_code == 422 and "reserved" in r.json()["error"]["message"], name
    assert client.post("/v1/me/tokens", json={"name": "laptop"}, headers=dev.h).status_code == 201


def test_replaying_a_sign_up_does_not_hand_out_the_owner_token(client, run):
    """SR-5: replaying a sign-up request (same Idempotency-Key, e.g. from a proxy log) returned the
    new owner's token to whoever replayed it."""
    key, body = uuid.uuid4().hex, {"email": f"o-{uuid.uuid4().hex[:6]}@example.com", "name": "O"}
    first = client.post("/v1/signup", json=body, headers={"Idempotency-Key": key})
    assert first.status_code == 202 and first.json()["token"]
    again = client.post("/v1/signup", json=body, headers={"Idempotency-Key": key})
    assert again.status_code in (200, 202) and not again.json().get("token")
    assert again.json()["tenant"]["id"] == first.json()["tenant"]["id"]
    assert client.get("/v1/whoami", headers=auth(first.json()["token"])).status_code == 200


def test_a_tenant_admin_cannot_make_or_remove_owners(client, paid_tenant):
    """SR-6: an admin could add a new owner (themselves under another email) or remove the owners."""
    corp = paid_tenant()
    admin = client.post(f"/v1/tenants/{corp.tenant_id}/members", headers=corp.h,
                        json={"email": "adm@corp.example", "name": "Adm", "role": "admin"}).json()
    ah = auth(admin["token"])
    r = client.post(f"/v1/tenants/{corp.tenant_id}/members", headers=ah,
                    json={"email": "me2@corp.example", "name": "Me", "role": "owner"})
    assert r.status_code == 403
    assert client.delete(f"/v1/tenants/{corp.tenant_id}/members/{corp.user_id}", headers=ah).status_code == 403
    # Admins still manage ordinary members; the owner still manages owners.
    assert client.post(f"/v1/tenants/{corp.tenant_id}/members", headers=ah,
                       json={"email": "m@corp.example", "name": "M"}).status_code == 201
    second = client.post(f"/v1/tenants/{corp.tenant_id}/members", headers=corp.h,
                         json={"email": "o2@corp.example", "name": "O2", "role": "owner"})
    assert second.status_code == 201


def test_impaired_identity_still_applies_the_tenant_network_policy(client, dev, run, admin):
    """SR-12: while identity was impaired, cached callers skipped `private_only` and rate limits."""
    pid, _ = dev.create_project(run=run)
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 200  # cached
    assert client.patch(f"/v1/tenants/{dev.tenant_id}", json={"management_access": "private_only"},
                        headers=dev.h).status_code == 200
    client.post("/v1/platform/impairments", json={"dependency": "identity", "impaired": True}, headers=admin)
    r = client.get(f"/v1/projects/{pid}", headers=dev.h)
    assert r.status_code == 403 and "private endpoint" in r.json()["error"]["message"]


@pytest.fixture
def anon_settings(settings):
    import dataclasses

    return dataclasses.replace(settings, anon_burst=3, anon_refill=0.001)


def test_anonymous_endpoints_are_rate_limited_per_address(anon_settings):
    """SR-13: sign-up, token exchange and sign-in had no limit at all (no tenant to charge)."""
    from fastapi.testclient import TestClient

    from control_plane.app import create_app

    with TestClient(create_app(anon_settings)) as c:
        codes = [c.post("/v1/oauth/token", json={"subject_token": "cpk_nope"}).status_code for _ in range(5)]
        assert codes[:3] == [401, 401, 401] and codes[3:] == [429, 429]
        r = c.post("/v1/signup", json={"email": "x@example.com", "name": "X"})
        assert r.status_code == 429 and r.headers["Retry-After"]
        assert c.get("/healthz").status_code == 200  # nothing else is affected


def test_dataplane_token_is_separate_from_the_operator_token(settings):
    """SR-15: log shippers and the connection layer held the operator token, which can do anything."""
    import dataclasses

    from fastapi.testclient import TestClient

    from control_plane.app import create_app

    dp = "dp-" + uuid.uuid4().hex
    with TestClient(create_app(dataclasses.replace(settings, dataplane_token=dp))) as c:
        r = c.post("/v1/dataplane/activity", json={"endpoint_id": "nope"}, headers=auth(dp))
        assert r.status_code == 404  # accepted as the data plane; the endpoint doesn't exist
        assert c.post("/v1/dataplane/activity", json={"endpoint_id": "nope"},
                      headers=auth(ADMIN)).status_code == 401
        assert c.get("/v1/platform/degraded-modes", headers=auth(dp)).status_code in (401, 403) or \
            c.get("/v1/tenants", headers=auth(dp)).status_code == 401
        assert c.get("/v1/tenants", headers=auth(dp)).status_code == 401


# ---- authorization ---------------------------------------------------------------------------------------------

def _member(client, corp, role="member"):
    m = client.post(f"/v1/tenants/{corp.tenant_id}/members", headers=corp.h,
                    json={"email": f"{uuid.uuid4().hex[:6]}@corp.example", "name": "M", "role": role}).json()
    return m["principal"]["id"], auth(m["token"])


def test_tenant_level_operations_are_not_readable_by_every_member(client, paid_tenant):
    """SR-20: any member could read tenant-level operations (onboarding, offboarding) by id."""
    corp = paid_tenant()
    op_id = corp.signup["operation"]["id"]
    _, mh = _member(client, corp)
    assert client.get(f"/v1/operations/{op_id}", headers=mh).status_code == 404
    assert client.get(f"/v1/operations/{op_id}", headers=corp.h).status_code == 200


def test_a_publishable_key_reads_no_tenant_data(client, dev, run):
    """SR-21: a publishable key (meant for browsers) passed the tenant-member check."""
    pid, _ = dev.create_project(run=run)
    pk = client.get(f"/v1/projects/{pid}", headers=dev.h).json()["publishable_key"]
    for path in (f"/v1/tenants/{dev.tenant_id}/members", f"/v1/tenants/{dev.tenant_id}/budgets",
                 f"/v1/tenants/{dev.tenant_id}/usage"):
        assert client.get(path, headers=auth(pk)).status_code in (403, 404), path


def test_a_viewer_cannot_reject_an_operation(client, dev, run):
    """SR-23: rejecting needed only VIEWER, so a viewer could cancel others' changes."""
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"require_approval": ["project.delete"]}, headers=dev.h)
    agent, _ = _setup_agent(client, dev, pid, agent_role="owner")
    h = auth(_exchange(client, dev.token, agent["token"], "cp-management"))
    op = client.delete(f"/v1/projects/{pid}", headers=h).json()["operation"]
    viewer = client.post(f"/v1/tenants/{dev.tenant_id}/members", headers=dev.h,
                         json={"email": "v@example.com", "name": "V"}).json()
    client.post(f"/v1/projects/{pid}/grants", json={"principal_id": viewer["principal"]["id"], "role": "viewer"},
                headers=dev.h)
    r = client.post(f"/v1/operations/{op['id']}:reject", headers=auth(viewer["token"]))
    assert r.status_code == 403
    assert dev.op(op["id"])["state"] == "awaiting_approval"


def test_budget_project_ids_are_not_an_oracle(client, paid_tenant, dev, run):
    """SR-26: creating a budget for another tenant's project said "belongs to another tenant"."""
    corp = paid_tenant()
    theirs, _ = dev.create_project(run=run)
    a = client.post(f"/v1/tenants/{corp.tenant_id}/budgets", headers=corp.h,
                    json={"amount": 10, "project_id": theirs})
    b = client.post(f"/v1/tenants/{corp.tenant_id}/budgets", headers=corp.h,
                    json={"amount": 10, "project_id": "prj_" + uuid.uuid4().hex})
    assert a.status_code == b.status_code == 404 and a.json()["error"]["message"] == b.json()["error"]["message"]


# ---- outbound requests ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("addr", ["100.64.0.1", "fec0::1", "64:ff9b::a00:1", "2002:a00:1::1", "::ffff:10.0.0.1",
                                  "169.254.169.254", "127.0.0.1", "10.1.2.3", "224.0.0.1"])
def test_outbound_refuses_non_public_addresses(addr):
    """SR-31: CGNAT, site-local and IPv4-in-IPv6 forms passed the old `is_private` check."""
    from control_plane import outbound

    host = f"[{addr}]" if ":" in addr else addr
    with pytest.raises(outbound.OutboundRefused):
        outbound.resolve(f"https://{host}/hook")


def test_outbound_connects_to_the_address_it_checked(monkeypatch):
    """SR-30: the check and the connection each resolved the name, so DNS could answer a public
    address to the check and a private one to the connection (rebinding)."""
    import http.server
    import socket
    import threading

    from control_plane import outbound

    seen = {}

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen["host"] = self.headers["Host"]
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    calls = []
    real = socket.getaddrinfo

    def rebinding(host, *a, **kw):
        if host == "hook.test":
            calls.append(host)
            # First answer: the one that's checked. Any later lookup would get somewhere else.
            ip = "127.0.0.1" if len(calls) == 1 else "192.0.2.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
        return real(host, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", rebinding)
    try:
        r = outbound.request("GET", f"http://hook.test:{port}/x", allow_private=True, timeout=5)
        assert r.status_code == 200 and r.content == b"ok"
        assert calls == ["hook.test"] and seen["host"] == f"hook.test:{port}"
    finally:
        srv.shutdown()


def test_outbound_caps_the_response_size():
    import http.server
    import threading

    from control_plane import outbound

    class Big(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"x" * 200_000)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Big)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with pytest.raises(outbound.OutboundFailed, match="too large"):
            outbound.request("GET", f"http://127.0.0.1:{srv.server_address[1]}/", allow_private=True,
                             max_bytes=10_000)
    finally:
        srv.shutdown()


# ---- SSO -------------------------------------------------------------------------------------------------------

@pytest.fixture
def idp():
    from tests.servers import FakeIdP

    s = FakeIdP()
    yield s
    s.close()


@pytest.fixture
def sso_client(settings):
    import dataclasses

    from fastapi.testclient import TestClient

    from control_plane.app import create_app

    with TestClient(create_app(dataclasses.replace(settings, allow_private_webhooks=True))) as c:
        yield c


def _corp(c):
    from tests.conftest import Dev

    slug = f"corp-{uuid.uuid4().hex[:6]}"
    r = c.post("/v1/tenants", headers=auth(ADMIN), json={"slug": slug, "name": slug, "home_region": "us-east-1",
                                                          "plan": "payg", "admin_email": f"admin@{slug}.example"})
    assert r.status_code == 202, r.text
    return Dev(c, r.json())


def test_sso_links_an_existing_member_only_with_an_explicitly_verified_email(sso_client, idp):
    """SR-14: a provider that omits `email_verified` could sign in as any invited member by email."""
    from tests.test_signin import _configure, _sso

    c = sso_client
    corp = _corp(c)
    _configure(c, corp, idp, jit=False)
    invited = c.post(f"/v1/tenants/{corp.tenant_id}/members", headers=corp.h,
                     json={"email": "inv@corp.example", "name": "Inv", "role": "admin"}).json()
    idp.mode = "no_email_verified"
    r = _sso(c, corp.tenant_id, idp, email="inv@corp.example", sub="attacker")
    assert r.status_code == 403 and "token" not in r.json()
    idp.mode = None
    r = _sso(c, corp.tenant_id, idp, email="inv@corp.example", sub="inv-1")
    assert r.status_code == 200 and r.json()["user"]["id"] == invited["principal"]["id"]


def test_token_exchange_honours_enforced_sso(sso_client, idp):
    """SR-3: under enforced SSO a member's pre-SSO API token was refused by the API but could still
    be exchanged for a fresh access token."""
    from tests.test_signin import _configure

    c = sso_client
    corp = _corp(c)
    member = c.post(f"/v1/tenants/{corp.tenant_id}/members", headers=corp.h,
                    json={"email": "m@corp.example", "name": "M"}).json()
    assert c.post("/v1/oauth/token", json={"subject_token": member["token"]}).status_code == 200
    _configure(c, corp, idp)
    assert c.patch(f"/v1/tenants/{corp.tenant_id}", json={"enforce_sso": True}, headers=corp.h).status_code == 200
    r = c.post("/v1/oauth/token", json={"subject_token": member["token"]})
    assert r.status_code == 401 and "single sign-on" in r.json()["error"]["message"]


# ---- secrets, errors and logs ----------------------------------------------------------------------------------

@pytest.mark.parametrize("text,secret", [
    ('{"client_secret": "s3cr3t-value"}', "s3cr3t-value"),
    ("redis://app:hunter2@cache:6379/0", "hunter2"),
    ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
    ("AKIAABCDEFGHIJKLMNOP leaked", "AKIAABCDEFGHIJKLMNOP"),
    ("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n-----END EC PRIVATE KEY-----", "MHcCAQEE"),
])
def test_log_redaction_covers_common_secret_shapes(text, secret):
    """SR-42: JSON-quoted secrets, non-Postgres URLs, Basic auth and key material went through."""
    from control_plane.observability import redact

    assert secret not in redact(text)


def test_tenant_visible_errors_do_not_map_the_platform():
    """SR-43: operation failure reasons carried raw exception text: engine addresses, internal
    host names, file paths."""
    from control_plane import errors
    from control_plane.observability import public_error

    raw = ('connection to server at "10.0.3.7", port 5432 failed; also tried engine-rw.cp.svc.cluster.local '
           "and /var/lib/cp/data/backups/b1.enc")
    out = public_error(Exception(raw))
    for leak in ("10.0.3.7", "engine-rw", "/var/lib"):
        assert leak not in out
    assert public_error(errors.Conflict("project is suspended")) == "project is suspended"


def test_engine_health_does_not_echo_the_exception(platform, monkeypatch):
    m = platform.registry.get("mercury")

    def down():
        raise OSError('could not connect to server at "10.9.8.7" port 5432')

    monkeypatch.setattr(m.backend, "ping", down)
    h = m.health()
    assert h["status"] == "degraded" and "10.9.8.7" not in str(h)


def test_responses_carry_browser_security_headers(client):
    """SR-41: no nosniff, no Referrer-Policy (verification links carry tokens), no HSTS."""
    r = client.get("/healthz")
    assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["Referrer-Policy"] == "no-referrer"
    assert "Strict-Transport-Security" not in r.headers  # plain http (local): not asserted
    r = client.get("/healthz", headers={"X-Forwarded-Proto": "https"})
    assert r.headers["Strict-Transport-Security"].startswith("max-age=")


def test_sign_up_does_not_return_the_mail_relays_error(settings):
    """SR-44: sign-up put the SMTP exception (relay host, its reply) in the response."""
    import dataclasses
    import socket

    from fastapi.testclient import TestClient

    from control_plane.app import create_app

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens here
    with TestClient(create_app(dataclasses.replace(settings, smtp_host="127.0.0.1", smtp_port=port))) as c:
        r = c.post("/v1/signup", json={"email": "a@example.com", "name": "A"})
        assert r.status_code == 202, r.text
        v = r.json()["verification"]
        assert v["sent"] is False and "127.0.0.1" not in str(v) and "Errno" not in str(v)


def test_mail_refuses_a_relay_without_tls_when_required():
    """SR-44: mail went over plain SMTP even to relays that offer STARTTLS; `required` refuses."""
    import socketserver
    import threading
    from email.message import EmailMessage
    from types import SimpleNamespace

    from control_plane.mail import MailError, send

    class Plain(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 plain ESMTP\r\n")
            for line in self.rfile:
                cmd = line.strip().upper()
                if cmd.startswith(b"EHLO"):
                    self.wfile.write(b"250-plain\r\n250 8BITMIME\r\n")
                elif cmd == b"DATA":
                    self.wfile.write(b"354 go\r\n")
                    for body in self.rfile:
                        if body in (b".\r\n", b".\n"):
                            break
                    self.wfile.write(b"250 queued\r\n")
                elif cmd == b"QUIT":
                    self.wfile.write(b"221 bye\r\n")
                    return
                else:
                    self.wfile.write(b"250 ok\r\n")

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Plain)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@example.com", "b@example.com", "x"
    msg.set_content("x")
    try:
        cfg = SimpleNamespace(smtp_host="127.0.0.1", smtp_port=srv.server_address[1], smtp_tls="required")
        with pytest.raises(MailError, match="does not offer TLS"):
            send(cfg, msg)
        send(SimpleNamespace(**{**vars(cfg), "smtp_tls": "auto"}), msg)  # a local relay still works
    finally:
        srv.shutdown()


# ---- deployment ------------------------------------------------------------------------------------------------

def test_deploy_script_keeps_secrets_off_command_lines():
    """SR-46: deploy.sh put every credential in kubectl's and python's argv (readable in
    /proc/<pid>/cmdline) and a store URL in a pod's env."""
    from pathlib import Path

    src = (Path(__file__).resolve().parents[1] / "deploy/aws/deploy.sh").read_text()
    assert "--from-literal" not in src
    assert '--env="URL=' not in src
    assert "json.loads(sys.argv[1])" not in src


def test_demo_ports_and_monitoring_are_not_open_to_the_network():
    """SR-47: the demo published Postgres, Vault and the API on every interface of the laptop;
    Prometheus' lifecycle API (shutdown, reload) and Alertmanager were open to the whole cluster."""
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parents[1]
    compose = yaml.safe_load((root / "demo/compose.yaml").read_text())
    for name, svc in compose["services"].items():
        for port in svc.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), (name, port)
    docs = list(yaml.safe_load_all((root / "deploy/monitoring/k8s/monitoring.yaml").read_text()))
    assert "--web.enable-lifecycle" not in str(docs)
    assert {d["metadata"]["name"] for d in docs if d and d["kind"] == "NetworkPolicy"} == \
        {"monitoring-ingress", "kube-state-metrics-ingress"}


def test_the_tour_shows_no_credentials_in_ci_logs(tmp_path):
    """SR-48, found on AWS staging: the verification tour printed the platform operator token and the
    test tenants' tokens, and deploy.sh copies the tour's output into the GitHub Actions log. Under
    CI (CP_TOUR_HIDE_SECRETS) it prints a short prefix of tenant tokens and no operator token; run by
    hand, a presenter still sees them in full."""
    import json
    import os
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    state = tmp_path / "tour.json"
    state.write_text(json.dumps({"dev": {"token": "cpk_aaaaaaaaaaaa_DANASECRET"},
                                 "acme": {"token": "cpk_bbbbbbbbbbbb_ACMESECRET"}}))

    def tokens(hide: str) -> str:
        env = {**os.environ, "PYTHONPATH": str(root), "DEMO_STATE": str(state), "NO_COLOR": "1",
               "CP_ADMIN_TOKEN": "OPERATORSECRET", "CP_TOUR_HIDE_SECRETS": hide}
        return subprocess.run([sys.executable, str(root / "demo/tour.py"), "tokens"], env=env,
                              capture_output=True, text=True, timeout=60, check=True).stdout

    shown = tokens("0")
    assert "DANASECRET" in shown and "ACMESECRET" in shown and "OPERATORSECRET" in shown
    hidden = tokens("1")
    for secret in ("DANASECRET", "ACMESECRET", "OPERATORSECRET"):
        assert secret not in hidden, hidden
    assert "cpk_aaaaaaaa" in hidden  # enough to tell the tokens apart
    # A live demo on a shared screen (deploy.sh demo): the test tenants' tokens, never the operator's.
    demo = tokens("operator")
    assert "DANASECRET" in demo and "ACMESECRET" in demo and "OPERATORSECRET" not in demo


def test_the_staging_tour_job_hides_credentials_under_github_actions():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    job = (root / "deploy/aws/k8s/tour-job.yaml").read_text()
    script = (root / "deploy/aws/deploy.sh").read_text()
    assert "CP_TOUR_HIDE_SECRETS" in job and "__HIDE_SECRETS__" in job
    assert 'GITHUB_ACTIONS:-' in script and "s#__HIDE_SECRETS__#$hide#" in script
    # deploy.sh demo, on a shared screen: tenant tokens for the console, never the operator token,
    # both as the interactive pod and as the streamed fallback.
    live = (root / "deploy/aws/k8s/tour-live.yaml").read_text()
    assert "{name: CP_TOUR_HIDE_SECRETS, value: operator}" in live and "NO_COLOR" not in live
    assert 'run_tour "$mode" operator follow' in script
    # The operator token is printed only on request (deploy.sh operator-token), and never in CI.
    assert "operator-token) operator_token" in script
    body = script.split("operator_token() {", 1)[1].split("\n}\n", 1)[0]
    assert 'GITHUB_ACTIONS:-' in body and "die " in body


def test_no_deploy_command_prints_the_operator_token_with_the_tour():
    """Found in the staging failover exercise: the tour that `deploy.sh switchover` runs at the end,
    and `deploy.sh verify` outside CI, printed the platform operator token on the presenter's
    screen. Only `deploy.sh operator-token` prints it, on request."""
    import re
    from pathlib import Path

    src = (Path(__file__).resolve().parents[1] / "deploy/aws/deploy.sh").read_text()
    calls = re.findall(r"^\s+run_tour \S+ (\S+)", src, re.M)
    assert calls and all(hide in ('operator', '"$hide"') for hide in calls), calls
    verify = src[src.index("verify() {"):src.index("\n}\n", src.index("verify() {"))]
    assert "local hide=operator" in verify


def test_every_tour_prints_the_console_address_the_presenter_can_open():
    """Found in the failover exercise: the tour that verify and switchover run printed
    http://cp-control-plane:8080/console, a name only resolvable inside the cluster."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    src = (root / "deploy/aws/deploy.sh").read_text()
    for manifest in ("tour-job.yaml", "tour-live.yaml"):
        assert "DEMO_PUBLIC_URL" in (root / "deploy/aws/k8s" / manifest).read_text(), manifest
        assert f's#__PUBLIC_URL__#$(console_url)#" "$HERE/k8s/{manifest}"' in src, manifest
