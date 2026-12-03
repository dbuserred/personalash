"""Bug hunt 3, infrastructure and best practice (BH3-INFRA-*, docs/threat-model.md).

Each test failed against the code before its fix. Terraform is read as text (no terraform or hcl2
needed), with the brace-matching reader of tests/test_threat_model_infra.py.
"""
from __future__ import annotations

import dataclasses
import hashlib
import logging
import re
import secrets
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from control_plane.config import Settings
from tests.test_strata import account, needs_pg, project, sapp, sc  # noqa: F401  (fixtures)
from tests.test_threat_model_infra import _blocks, _tf


# ---- BH3-INFRA-1: the console sign-in binding cookie behind a TLS-terminating proxy -------------------

def _social_app(settings, public_url):
    return create_app(dataclasses.replace(settings, public_url=public_url,
                                          google_client_id="console.apps.googleusercontent.com",
                                          google_client_secret="x", github_client_id="gh-client",
                                          github_client_secret="y"))


def _binding(r, kind):
    found = [h for h in r.headers.get_list("set-cookie") if f"strata-signin-{kind}=" in h]
    assert found, r.headers.get_list("set-cookie")
    name = found[0].split("=", 1)[0]
    return name, [a.strip().lower() for a in found[0].split(";")[1:]]


@pytest.mark.parametrize("kind", ["google", "github"])
def test_bh3_infra_1_signin_binding_cookie_is_secure_and_host_prefixed_behind_the_load_balancer(settings, kind):
    """In EKS the pod is reached over plain http (the ALB, or CloudFront then the ALB, ends TLS):
    the cookie is decided from CP_PUBLIC_URL, as the OAuth server's and SAML's are."""
    with TestClient(_social_app(settings, "https://strata.example.com"), base_url="http://10.10.3.7:8080") as c:
        r = c.post(f"/strata/v1/{kind}/signin", headers={"X-Forwarded-Proto": "https"})
        assert r.status_code == 200, r.text
        name, attrs = _binding(r, kind)
        assert name == f"__Host-strata-signin-{kind}", (name, attrs)
        assert "secure" in attrs and "httponly" in attrs and "path=/" in attrs, attrs
        assert not any(a.startswith("domain=") for a in attrs), attrs  # __Host- forbids a Domain


def test_bh3_infra_1_local_http_without_a_public_url_keeps_a_plain_cookie(settings):
    """Local development over http (no CP_PUBLIC_URL): no prefix and no Secure, or the browser
    would drop the cookie and no sign-in could finish."""
    with TestClient(_social_app(settings, ""), base_url="http://localhost:8080") as c:
        name, attrs = _binding(c.post("/strata/v1/google/signin"), "google")
        assert name == "strata-signin-google" and "secure" not in attrs, (name, attrs)


def test_bh3_infra_1_set_and_check_agree_on_the_cookie_name(settings):
    """The callback looks the cookie up under the name the start set: a sign-in started behind the
    proxy finishes behind it (check_signin_binding finds the cookie, and clears it Secure)."""
    from starlette.requests import Request
    from starlette.responses import Response

    from control_plane.strata.accounts import bind_signin, check_signin_binding

    app = _social_app(settings, "https://strata.example.com")
    with TestClient(app):
        def req(cookie=""):
            scope = {"type": "http", "method": "GET", "scheme": "http", "path": "/", "query_string": b"",
                     "server": ("10.10.3.7", 8080), "headers": [(b"cookie", cookie.encode())] if cookie else [],
                     "app": app}
            return Request(scope)

        out = Response()
        bind_signin(req(), out, "google", "state-1", 600)
        name, value = out.headers["set-cookie"].split(";")[0].split("=", 1)
        assert name == "__Host-strata-signin-google"
        done = Response()
        check_signin_binding(req(f"{name}={value}"), done, "google", "state-1")  # no exception: same browser
        cleared = done.headers["set-cookie"].lower()
        assert cleared.startswith("__host-strata-signin-google=") and "secure" in cleared


def test_bh3_infra_1_no_cookie_is_decided_from_the_pods_own_scheme():
    """Every cookie setter decides Secure (and __Host-) from the public URL, never from
    request.url.scheme alone (http on the pod behind the load balancer)."""
    root = Path(__file__).resolve().parents[1] / "control_plane"
    bad = []
    for p in root.rglob("*.py"):
        text = p.read_text()
        for m in re.finditer(r"(set_cookie|delete_cookie)\((?:[^()]|\([^()]*\))*\)", text, re.S):
            if "url.scheme" in m.group(0):
                bad.append(f"{p.relative_to(root)}: {m.group(0)[:80]}")
    assert not bad, bad
    acc = (root / "strata/accounts.py").read_text()
    assert '"__Host-" if request.url.scheme' not in acc


# ---- BH3-INFRA-2: deleting an organization purges every project's Strata data -------------------------

def _run(app, rounds=40):
    for _ in range(rounds):
        app.state.controller.run_until_idle(200)
        clock.advance(2)


@pytest.fixture
def oapp(settings):
    app = create_app(dataclasses.replace(settings, strata_show_links=True, max_attempts=3, backoff_base=0))
    with TestClient(app) as c:
        yield app, c


def _org_with_project(app, c, email="dev@example.com", name="todo-app"):
    r = c.post("/strata/v1/signup", json={"email": email, "password": "correct horse"})
    link = r.json()["delivery"]["link"]
    r = c.post("/strata/v1/verify", json={"token": link.split("token=")[1], "password": "correct horse"})
    s = {"Authorization": f"Bearer {r.json()['session']}"}
    o = c.post("/strata/v1/orgs", json={"name": "Acme", "plan": "free", "audience": "Personal",
                                        "building": "AI assistant or agent"}, headers=s).json()
    t = c.post(f"/strata/v1/orgs/{o['id']}/token", headers=s).json()
    h = {"Authorization": f"Bearer {t['token']}"}
    _run(app, 5)
    r = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": name}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    _run(app)
    return o["id"], pid, h


def _seed(app, c, pid, h):
    """The project's API key (and its secret), a stored file and an alert rule."""
    from control_plane.models import AlertRule, Project

    assert c.get(f"/strata/v1/projects/{pid}/api", headers=h).status_code == 200
    d = Path(app.state.platform.settings.data_dir) / "strata" / pid / "storage"
    d.mkdir(parents=True, exist_ok=True)
    (d / "upload.bin").write_bytes(b"a customer's file")
    with app.state.platform.sessions() as db:
        tid = db.get(Project, pid).tenant_id
        db.add(AlertRule(tenant_id=tid, project_id=pid, name="slow", metric="p95_latency_ms", comparator=">",
                         threshold=500.0))
        db.commit()


def _leftovers(app, pid):
    from control_plane.models import AlertRule, Secret, StrataProjectKey

    files = Path(app.state.platform.settings.data_dir) / "strata" / pid
    with app.state.platform.sessions() as db:
        key = db.scalars(select(StrataProjectKey).where(StrataProjectKey.project_id == pid)).first()
        secrets_ = db.scalars(select(Secret).where(Secret.project_id == pid, Secret.deleted_at.is_(None),
                                                   Secret.name == "strata-jwt-secret")).all()
        rules = db.scalars(select(AlertRule).where(AlertRule.project_id == pid, AlertRule.deleted_at.is_(None))).all()
    return {"files": files.exists(), "api_key_row": key is not None, "live_rules": len(rules),
            "api_key_secret": bool(secrets_)}


GONE = {"files": False, "api_key_row": False, "live_rules": 0, "api_key_secret": False}


def test_bh3_infra_2_deleting_the_project_purges_its_strata_data(oapp):
    """The control: what deleting one project does, offboarding must do for each."""
    app, c = oapp
    _tid, pid, h = _org_with_project(app, c)
    _seed(app, c, pid, h)
    assert c.delete(f"/v1/projects/{pid}", headers=h).status_code == 202
    _run(app)
    assert _leftovers(app, pid) == GONE


def test_bh3_infra_2_offboarding_the_organization_purges_every_projects_strata_data(oapp):
    app, c = oapp
    tid, pid, h = _org_with_project(app, c)
    _seed(app, c, pid, h)
    before = _leftovers(app, pid)
    assert before["files"] and before["api_key_row"] and before["live_rules"] == 1, before
    r = c.post(f"/v1/tenants/{tid}:offboard", headers=h)
    assert r.status_code == 202, r.text
    _run(app)
    assert _leftovers(app, pid) == GONE


def test_bh3_infra_2_the_offboarding_step_is_safe_to_run_again(oapp):
    """A retried delete_projects step (or one that runs after a partial attempt) purges again
    harmlessly: purge and retire_project_rules are idempotent."""
    from control_plane.models import Project
    from control_plane.notify import retire_project_rules
    from control_plane.strata.dataplane import purge

    app, c = oapp
    tid, pid, h = _org_with_project(app, c)
    _seed(app, c, pid, h)
    assert c.post(f"/v1/tenants/{tid}:offboard", headers=h).status_code == 202
    _run(app)
    with app.state.platform.sessions() as db:
        proj = db.get(Project, pid)
        purge(db, app.state.platform, proj)
        assert retire_project_rules(db, pid) == 0
        db.commit()
    assert _leftovers(app, pid) == GONE


def test_bh3_infra_2_organizations_offboarded_before_the_fix_are_swept_once(oapp, monkeypatch, caplog):
    """An organization offboarded by the old code kept its projects' Strata data. The controller's
    one-time sweep (strata/dataplane.py:sweep_offboarded) finds and purges it, logs the counts,
    leaves live projects alone, and then stops looking."""
    import control_plane.notify as notify
    import control_plane.strata.dataplane as dataplane

    app, c = oapp
    tid, pid, h = _org_with_project(app, c)
    _seed(app, c, pid, h)
    _other_tid, live_pid, h2 = _org_with_project(app, c, email="other@example.com", name="keep-me")
    _seed(app, c, live_pid, h2)
    # The old offboarding: no purge, no rules retired.
    real_purge, real_retire = dataplane.purge, notify.retire_project_rules
    monkeypatch.setattr(dataplane, "purge", lambda db, platform, proj: None)
    monkeypatch.setattr(notify, "retire_project_rules", lambda db, project_id: 0)
    assert c.post(f"/v1/tenants/{tid}:offboard", headers=h).status_code == 202
    _run(app)
    assert _leftovers(app, pid)["files"] and _leftovers(app, pid)["api_key_row"]
    monkeypatch.setattr(dataplane, "purge", real_purge)
    monkeypatch.setattr(notify, "retire_project_rules", real_retire)

    with app.state.platform.sessions() as db:
        assert dataplane.offboarded_leftovers(db, app.state.platform) == [pid]
    ctl = app.state.controller
    ctl._offboard_sweep_pending = True  # a new controller process (the deploy of this fix)
    with caplog.at_level(logging.INFO, logger="control_plane.strata"):
        _run(app, 3)
    assert _leftovers(app, pid) == GONE
    assert "1 project(s) found, 1 purged, 0 failed" in caplog.text
    assert ctl._offboard_sweep_pending is False  # a pass found nothing left: it stops looking
    assert dataplane.sweep_offboarded(app.state.platform) == {"found": 0, "purged": 0, "failed": 0}
    live = _leftovers(app, live_pid)
    assert live["files"] and live["api_key_row"] and live["live_rules"] == 1, live


def test_bh3_infra_2_one_failing_project_does_not_stop_the_sweep(oapp, monkeypatch):
    import control_plane.strata.dataplane as dataplane

    app, c = oapp
    first = _org_with_project(app, c, email="a@example.com", name="one")
    second = _org_with_project(app, c, email="b@example.com", name="two")
    for tid, pid, h in (first, second):
        _seed(app, c, pid, h)
    real = dataplane.purge
    monkeypatch.setattr(dataplane, "purge", lambda db, platform, proj: None)
    for tid, _pid, h in (first, second):
        assert c.post(f"/v1/tenants/{tid}:offboard", headers=h).status_code == 202
    _run(app)
    broken = first[1]

    def flaky(db, platform, proj):
        if proj.id == broken:
            raise RuntimeError("simulated failure")
        return real(db, platform, proj)

    monkeypatch.setattr(dataplane, "purge", flaky)
    got = dataplane.sweep_offboarded(app.state.platform)
    assert got == {"found": 2, "purged": 1, "failed": 1}
    assert _leftovers(app, second[1])["api_key_row"] is False
    monkeypatch.setattr(dataplane, "purge", real)
    assert dataplane.sweep_offboarded(app.state.platform) == {"found": 1, "purged": 1, "failed": 0}
    assert _leftovers(app, broken)["files"] is False


# ---- BH3-INFRA-5: the AWS-integration role never assumes roles in Strata's own account ----------------

def _inner(body: str, name: str) -> list[str]:
    """Bodies of the nested `name { ... }` blocks of a block body (braces matched)."""
    out = []
    for m in re.finditer(rf"^\s*{name}\s*\{{", body, re.M):
        depth, i = 1, m.end()
        while depth and i < len(body):
            depth += {"{": 1, "}": -1}.get(body[i], 0)
            i += 1
        out.append(body[m.end():i - 1])
    return out


def test_bh3_infra_5_the_api_role_can_not_assume_roles_in_the_platform_account():
    doc = _blocks(_tf("staging/aws_integration.tf"), "data", "aws_iam_policy_document")["api_aws"]
    denies = [s for s in _inner(doc, "statement") if re.search(r'effect\s*=\s*"Deny"', s)]
    assert denies, "no Deny statement in api_aws"
    d = denies[0]
    assert '"sts:AssumeRole"' in d and '"sts:TagSession"' in d
    assert re.search(r'resources\s*=\s*\["\*"\]', d)
    cond = _inner(d, "condition")
    assert cond and 'variable = "aws:ResourceAccount"' in re.sub(r"\s+", " ", cond[0])
    assert re.search(r'test\s*=\s*"StringEquals"', cond[0])
    assert "data.aws_caller_identity.current.account_id" in cond[0]
    # The allow still names only StrataAccess-* roles.
    allows = [s for s in _inner(doc, "statement") if s not in denies]
    assert len(allows) == 1 and "role/StrataAccess-*" in allows[0]


# ---- BH3-INFRA-6: the store logs connections and exports its log --------------------------------------

def test_bh3_infra_6_connections_are_logged_and_the_postgres_log_is_exported():
    main = _tf("modules/region/main.tf")
    pg = _blocks(main, "resource", "aws_db_parameter_group")["this"]
    params = {}
    for p in _inner(pg, "parameter"):
        name = re.search(r'name\s*=\s*"([^"]+)"', p).group(1)
        params[name] = re.search(r'value\s*=\s*"([^"]+)"', p).group(1)
    assert params.get("log_connections") == "1" and params.get("log_disconnections") == "1", params
    assert params.get("rds.force_ssl") == "1"
    store = _blocks(main, "resource", "aws_db_instance")["store"]
    assert re.search(r'enabled_cloudwatch_logs_exports\s*=\s*\["postgresql"\]', store)
    assert re.search(r"depends_on\s*=\s*\[aws_cloudwatch_log_group\.db\]", store)
    group = _blocks(main, "resource", "aws_cloudwatch_log_group")["db"]
    assert '"/aws/rds/instance/${var.name}-store/postgresql"' in group  # the name RDS writes to
    assert re.search(r"retention_in_days\s*=\s*var\.db_log_retention_days", group)
    variables = _tf("modules/region/variables.tf")
    assert re.search(r'variable "db_log_retention_days"\s*\{[^}]*default\s*=\s*\d+', variables)


# ---- BH3-INFRA-7: scrypt at OWASP's cost, older hashes upgraded on sign-in -----------------------------

def _old_hash(password: str, n: int = 2 ** 14) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=8, p=1, dklen=32)
    return f"scrypt${n}$8$1${salt.hex()}${digest.hex()}"


@pytest.mark.production_password_cost
def test_bh3_infra_7_new_password_hashes_use_at_least_owasp_scrypt_cost():
    from control_plane.strata import tokens

    stored = tokens.hash_password("correct horse battery staple")
    _, n, r, p, _salt, _digest = stored.split("$")
    assert int(n) >= 2 ** 17 and int(r) >= 8 and int(p) >= 1, (n, r, p)
    assert tokens.check_password("correct horse battery staple", stored)  # maxmem fits 128 MiB
    assert not tokens.check_password("wrong", stored)
    assert not tokens.needs_rehash(stored)


@pytest.mark.production_password_cost
def test_bh3_infra_7_old_hashes_still_verify_and_are_recognized_for_upgrade():
    from control_plane.strata import tokens

    old = _old_hash("pw-long-enough")
    assert tokens.check_password("pw-long-enough", old) and not tokens.check_password("nope", old)
    assert tokens.needs_rehash(old)
    # Accounts without a password (social or phone sign-in) are never "upgraded" to one.
    for marker in ("google$", "github$", "oauth$", "phone$", "", None):
        assert not tokens.needs_rehash(marker) and not tokens.check_password("x", marker)


@pytest.mark.production_password_cost
def test_bh3_infra_7_a_stored_hash_cannot_make_the_process_allocate_gigabytes():
    """An end user's hash sits in the project's own database, which its owner can write."""
    from control_plane.strata import tokens

    huge = f"scrypt${2 ** 24}$8$1${'00' * 16}${'00' * 32}"
    assert tokens.check_password("x", huge) is False


@pytest.mark.production_password_cost
def test_bh3_infra_7_hashes_run_one_at_a_time_and_waiters_get_429(monkeypatch):
    """At 128 MiB a hash, an API process's 40 threadpool threads must not all hash at once."""
    from control_plane import errors
    from control_plane.strata import tokens

    assert tokens.HASH_CONCURRENCY == 1
    monkeypatch.setattr(tokens, "HASH_WAIT_S", 0.05)
    assert tokens._slots.acquire(timeout=1)
    try:
        with pytest.raises(errors.Throttled):
            tokens.hash_password("pw")
    finally:
        tokens._slots.release()
    peak, running, lock = [0], [0], threading.Lock()
    real = hashlib.scrypt

    def counting(*a, **kw):
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        try:
            return real(*a, **kw)
        finally:
            with lock:
                running[0] -= 1

    monkeypatch.setattr(tokens, "HASH_WAIT_S", 30.0)
    monkeypatch.setattr(tokens.hashlib, "scrypt", counting)
    threads = [threading.Thread(target=tokens.hash_password, args=("pw",)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert peak[0] == 1


@pytest.mark.production_password_cost
def test_bh3_infra_7_console_sign_in_upgrades_an_old_hash(sc, sapp):
    from control_plane.models import StrataAccount
    from control_plane.strata import tokens

    account(sc, "old@example.com", "pw-long-enough")
    with sapp.state.platform.sessions() as db:
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == "old@example.com")).one()
        acc.password_hash = _old_hash("pw-long-enough")
        db.commit()
    assert sc.post("/strata/v1/signin", json={"email": "old@example.com", "password": "wrong-one"}).status_code == 401
    with sapp.state.platform.sessions() as db:
        stored = db.scalars(select(StrataAccount.password_hash).where(StrataAccount.email == "old@example.com")).one()
    assert stored.split("$")[1] == str(2 ** 14)  # a wrong password changes nothing
    r = sc.post("/strata/v1/signin", json={"email": "old@example.com", "password": "pw-long-enough"})
    assert r.status_code == 200, r.text
    with sapp.state.platform.sessions() as db:
        stored = db.scalars(select(StrataAccount.password_hash).where(StrataAccount.email == "old@example.com")).one()
    assert stored.split("$")[1] == str(2 ** 17) and not tokens.needs_rehash(stored)
    assert sc.post("/strata/v1/signin", json={"email": "old@example.com", "password": "pw-long-enough"}
                   ).status_code == 200


@needs_pg
@pytest.mark.production_password_cost
def test_bh3_infra_7_end_user_sign_in_upgrades_an_old_hash(sc, project):
    from control_plane.strata import tokens

    base, anon, service = project["base"], project["anon"], project["service"]
    assert sc.post(f"{base}/auth/v1/signup", json={"email": "eu@example.com", "password": "secret123"},
                   headers=anon).status_code == 200
    old = _old_hash("secret123")

    def query(q):
        r = sc.post(f"{base}/pg/v1/query", json={"query": q}, headers=service)
        assert r.status_code == 200, r.text
        return r.json()

    query(f"update auth.users set encrypted_password = '{old}' where email = 'eu@example.com'")
    r = sc.post(f"{base}/auth/v1/token?grant_type=password", json={"email": "eu@example.com", "password": "secret123"},
                headers=anon)
    assert r.status_code == 200, r.text
    rows = query("select encrypted_password from auth.users where email = 'eu@example.com'")["rows"]
    stored = rows[0]["encrypted_password"] if isinstance(rows[0], dict) else rows[0][0]
    assert stored.split("$")[1] == str(2 ** 17) and not tokens.needs_rehash(stored)
    assert sc.post(f"{base}/auth/v1/token?grant_type=password", json={"email": "eu@example.com",
                                                                      "password": "secret123"},
                   headers=anon).status_code == 200


# ---- BH3-INFRA-8: Settings' repr shows no secret ------------------------------------------------------

SECRET_VALUES = {
    "admin_token": "ADMIN-SENTINEL-1",
    "master_key": "MASTER-SENTINEL-2",
    "database_url": "postgresql://cp:DBPW-SENTINEL-3@db:5432/cp",
    "mercury_admin_url": "postgresql://postgres:ENGINEPW-SENTINEL-4@engine:5432/postgres",
    "replica_url": "postgresql://cp:REPLICAPW-SENTINEL-5@db2:5432/cp",
    "directory_url": "postgresql://cp:DIRPW-SENTINEL-6@db2:5432/dir",
    "metrics_token": "METRICS-SENTINEL-7",
    "dataplane_token": "DATAPLANE-SENTINEL-8",
    "origin_secret": "ORIGIN-SENTINEL-9",
    "anthropic_api_key": "AI-SENTINEL-10",
    "github_client_secret": "GH-SENTINEL-11",
    "github_app_private_key": "GHKEY-SENTINEL-12",
    "github_webhook_secret": "GHHOOK-SENTINEL-13",
    "google_client_secret": "GOOGLE-SENTINEL-14",
    "vercel_client_secret": "VERCEL-SENTINEL-15",
    "strata_cache_url": "rediss://default:CACHEPW-SENTINEL-16@cache:6379",
    "strata_cache_password": "CACHE-SENTINEL-17",
    "valkey_url": "rediss://default:VALKEYPW-SENTINEL-18@valkey:6379",
    "valkey_token": "VALKEY-SENTINEL-19",
}


def test_bh3_infra_8_settings_repr_shows_no_secret():
    s = Settings(**SECRET_VALUES)
    text = repr(s) + str(s)
    leaked = sorted(k for k, v in SECRET_VALUES.items() if v in text)
    assert leaked == [], f"repr(Settings) prints: {leaked}"
    assert s.admin_token == "ADMIN-SENTINEL-1"  # still there to use


def test_bh3_infra_8_every_credential_or_url_field_is_hidden():
    """A new field named like a secret, or a URL that can carry a password, must be repr=False too.
    Public URLs and file paths are named here as the exceptions they are."""
    public = {"public_url", "github_oauth_url", "github_api_url", "mercury_public_address", "tls_cert_file",
              "tls_key_file", "strata_cache_ca", "aws_trust_principal_arn"}
    shown = [f.name for f in dataclasses.fields(Settings) if f.repr]
    risky = [n for n in shown if n not in public and not n.endswith("_s")  # durations (token_ttl_s)
             and re.search(r"(token|secret|password|private_key|master_key|api_key|_url$|_dsn$)", n)]
    assert risky == [], risky
