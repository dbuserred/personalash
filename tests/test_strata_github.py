"""Strata's GitHub integration (control_plane/strata/github): sign in with GitHub, connect a
project to a repository through the GitHub App, migrations on a push to the production branch,
preview branches per pull request, and the webhook's defences (TM-GITHUB-* in
docs/threat-model.md).

No real network: tests/fake_github.py stands in for github.com and api.github.com, and a router
sends the platform's calls there (still https-only and private-address-free on the platform side).
The project-database tests need a real Postgres (CP_TEST_MERCURY_URL)."""
import dataclasses
import hashlib
import hmac
import json
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app, outbound
from control_plane.models import (Resource, StrataAccount, StrataGithubIdentity,
                                  StrataGithubRun)
from tests.conftest import MERCURY_URL
from tests.fake_github import FakeGitHub, new_app_key

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")

PEM, PUBLIC_KEY = new_app_key()
APP_ID, CLIENT_ID, CLIENT_SECRET = "424242", "Iv23.testclient", "SECRETclientsecret0001"
WEBHOOK_SECRET = "SECRETwebhook-0123456789"
PUBLIC = "https://strata.example.com"
REPO = "acme/shop"


@pytest.fixture
def gh(monkeypatch):
    from control_plane.strata.github import client

    client._tokens.clear()
    g = FakeGitHub(APP_ID, PUBLIC_KEY, CLIENT_ID, CLIENT_SECRET)
    monkeypatch.setattr(outbound, "request", g.route(outbound.request))
    yield g
    g.close()
    client._tokens.clear()


@pytest.fixture
def gapp(settings):
    app = create_app(dataclasses.replace(
        settings, strata_show_links=True, public_url=PUBLIC, github_client_id=CLIENT_ID,
        github_client_secret=CLIENT_SECRET, github_app_id=APP_ID, github_app_slug="strata-test",
        github_app_private_key=PEM, github_webhook_secret=WEBHOOK_SECRET))
    return app


def drop_databases(app):
    """The branch databases this test made on the shared Postgres (each is several MB)."""
    mercury = app.state.platform.registry.get("mercury")
    if not getattr(mercury, "real", False):
        return
    from control_plane.adapters.mercury import db_name

    with app.state.platform.sessions() as db:
        ids = list(db.scalars(select(Resource.id).where(Resource.kind == "branch", Resource.service == "mercury")))
    for rid in ids:
        try:
            mercury.backend.drop_database(db_name(rid))
        except Exception:  # noqa: BLE001 - best effort
            pass


@pytest.fixture
def c(gapp):
    # A browser on the https site (PUBLIC): the console's sign-in binding cookie is Secure and
    # __Host- there (BH3-INFRA-1), and a browser sends it back only over https.
    with TestClient(gapp, base_url="https://testserver") as client:
        yield client
        drop_databases(gapp)


def run(app, rounds=40):
    for _ in range(rounds):
        app.state.controller.run_until_idle(200)
        clock.advance(2)


def account(c, email="dev@example.com", password="correct horse"):
    r = c.post("/strata/v1/signup", json={"email": email, "password": password})
    assert r.status_code == 202, r.text
    token = r.json()["delivery"]["link"].split("token=")[1]
    r = c.post("/strata/v1/verify", json={"token": token, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['session']}"}


def org(c, s, name="Acme Labs", plan="free"):
    r = c.post("/strata/v1/orgs", json={"name": name, "plan": plan}, headers=s)
    assert r.status_code == 201, r.text
    o = r.json()
    t = c.post(f"/strata/v1/orgs/{o['id']}/token", headers=s).json()
    return o, {"Authorization": f"Bearer {t['token']}"}


def deliver(c, event, payload, *, delivery=None, secret=WEBHOOK_SECRET, raw=None):
    body = raw if raw is not None else json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return c.post("/strata/v1/github/webhook", content=body, headers={
        "X-GitHub-Event": event, "X-GitHub-Delivery": delivery or str(uuid.uuid4()), "X-Hub-Signature-256": sig,
        "Content-Type": "application/json"})


def q(url):
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


class World:
    """An owner with an organization and a project connected to acme/shop."""

    def __init__(self, c, app, gh, *, email="owner@example.com", plan="free", repo=REPO, login="octo"):
        self.c, self.app, self.gh = c, app, gh
        self.s = account(c, email)
        self.org, self.h = org(c, self.s, plan=plan)
        run(app, 3)
        self.ws = c.post(f"/strata/v1/orgs/{self.org['id']}/token", headers=self.s).json()["workspace_id"]
        r = c.post("/v1/projects", json={"workspace_id": self.ws, "name": "shop"},
                   headers={**self.h, "Idempotency-Key": uuid.uuid4().hex})
        assert r.status_code == 202, r.text
        self.pid = r.json()["project"]["id"]
        run(app)
        self.uid = gh.add_user(login, email)
        try:
            self.repo_id = gh.repo(repo)["id"]
        except StopIteration:
            self.repo_id = gh.add_repo(repo)
        self.repo = repo
        self.inst = gh.install(login, [self.uid], [self.repo_id])

    def connect(self, directory="strata", branch="main", forks=False, inst=None):
        r = self.c.post(f"/strata/v1/projects/{self.pid}/github:connect", headers=self.h)
        assert r.status_code == 200, r.text
        install = q(r.json()["install_url"])
        # Installed on GitHub: back to the setup URL with the installation, then authorize.
        r = self.c.post("/strata/v1/github/callback", headers=self.s, json={
            "state": install["state"], "installation_id": str(inst or self.inst), "setup_action": "install"})
        assert r.status_code == 200 and r.json()["status"] == "authorize", r.text
        code, state = self.gh.authorize(r.json()["authorize_url"], self.uid)
        r = self.c.post("/strata/v1/github/callback", headers=self.s, json={"state": state, "code": code})
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "connected" and r.json()["project_id"] == self.pid
        r = self.c.put(f"/strata/v1/projects/{self.pid}/github", headers=self.h, json={
            "repository_id": str(self.repo_id), "directory": directory, "production_branch": branch,
            "allow_forks": forks})
        assert r.status_code == 200, r.text
        return r.json()

    def push(self, files, branch="main", delivery=None):
        sha = self.gh.commit(self.repo, files, branch)
        r = deliver(self.c, "push", {"ref": f"refs/heads/{branch}", "after": sha, "installation": {"id": self.inst},
                                     "repository": {"id": self.repo_id, "full_name": self.repo}}, delivery=delivery)
        return sha, r

    def pr(self, number, files, action="opened", fork_repo_id=None, delivery=None):
        sha = self.gh.commit(self.repo, files, branch=None)
        pr = self.gh.open_pr(self.repo, number, sha, fork_repo_id=fork_repo_id)
        if action == "closed":
            pr["state"] = "closed"
        r = deliver(self.c, "pull_request", {"action": action, "number": number, "pull_request": {"number": number},
                                             "installation": {"id": self.inst},
                                             "repository": {"id": self.repo_id, "full_name": self.repo}},
                    delivery=delivery)
        assert r.status_code == 202, r.text
        return sha

    def close_pr(self, number):
        self.gh.repo(self.repo)["pulls"][number]["state"] = "closed"
        r = deliver(self.c, "pull_request", {"action": "closed", "number": number, "installation": {"id": self.inst},
                                             "repository": {"id": self.repo_id, "full_name": self.repo}})
        assert r.status_code == 202, r.text

    def sql(self, query, branch=None):
        api = self.c.get(f"/strata/v1/projects/{self.pid}/api", headers=self.h).json()
        url = f"/p/{self.pid}/pg/v1/query" + (f"?branch={branch}" if branch else "")
        r = self.c.post(url, json={"query": query}, headers={"apikey": api["service_role_key"]})
        return r

    def state(self):
        return self.c.get(f"/strata/v1/projects/{self.pid}/github", headers=self.h).json()

    def branches(self):
        with self.app.state.platform.sessions() as db:
            return {r.name: r for r in db.scalars(select(Resource).where(
                Resource.project_id == self.pid, Resource.kind == "branch", Resource.deleted_at.is_(None)))}


MIG1 = "create table orders (id bigint generated by default as identity primary key, total numeric not null);"
MIG2 = "alter table orders add column note text;"
MIG3 = "create index orders_total on orders (total);"


def mig(*sqls, directory="strata", seed=None, names=None):
    names = names or ["20261126120000_create_orders", "20261126130000_add_note", "20261126140000_index_total"]
    out = {f"{directory}/migrations/{n}.sql": s for n, s in zip(names, sqls)}
    out["README.md"] = "# shop"
    if seed is not None:
        out[f"{directory}/seed.sql"] = seed
    return out


# ---- configuration and sign-in (no engine needed) ------------------------------------------------------

def test_config_says_what_is_set_up(c, settings):
    assert c.get("/strata/v1/github/config").json() == {"signin": True, "connect": True, "app_slug": "strata-test",
                                                        "host": "github.com"}
    bare = create_app(dataclasses.replace(settings, strata_show_links=True))
    with TestClient(bare) as b:
        assert b.get("/strata/v1/github/config").json()["signin"] is False
        assert b.post("/strata/v1/github/signin").status_code == 501
        # Without a webhook secret the webhook doesn't exist.
        assert deliver(b, "ping", {}).status_code == 404


def _github_signin(c, gh, uid):
    r = c.post("/strata/v1/github/signin")
    assert r.status_code == 200, r.text
    url = r.json()["authorization_url"]
    p = q(url)
    assert url.startswith("https://github.com/login/oauth/authorize?")
    assert p["code_challenge_method"] == "S256" and len(p["code_challenge"]) >= 43 and p["state"]
    assert p["redirect_uri"] == f"{PUBLIC}/dashboard/github/callback"
    code, state = gh.authorize(url, uid)
    return c.post("/strata/v1/github/callback", json={"state": state, "code": code})


def test_sign_in_with_github_creates_an_account_by_verified_email_and_links_the_user(c, gh, gapp):
    uid = gh.add_user("octocat", "Octo@Example.com")
    r = _github_signin(c, gh, uid)
    assert r.status_code == 200, r.text
    assert r.json()["session"].startswith("sts_") and r.json()["account"]["email"] == "octo@example.com"
    s = {"Authorization": f"Bearer {r.json()['session']}"}
    assert c.get("/strata/v1/me", headers=s).status_code == 200
    with gapp.state.platform.sessions() as db:
        ident = db.get(StrataGithubIdentity, str(uid))
        acc = db.get(StrataAccount, ident.account_id)
        assert acc.email == "octo@example.com" and acc.verified_at is not None and ident.login == "octocat"
    # Signing in again reaches the same account, even after the GitHub email changes.
    gh.users[uid]["emails"] = [{"email": "new@example.com", "primary": True, "verified": True}]
    r2 = _github_signin(c, gh, uid)
    assert r2.status_code == 200 and r2.json()["account"]["id"] == r.json()["account"]["id"]
    # The account has no password: password sign-in doesn't work for it.
    assert c.post("/strata/v1/signin", json={"email": "octo@example.com", "password": "github$"}).status_code == 401


def test_sign_in_with_github_links_an_existing_password_account(c, gh):
    s = account(c, "dev@example.com")
    me = c.get("/strata/v1/me", headers=s).json()
    uid = gh.add_user("dev", "dev@example.com")
    r = _github_signin(c, gh, uid)
    assert r.status_code == 200 and r.json()["account"]["id"] == me["id"]
    # The password still works too.
    assert c.post("/strata/v1/signin", json={"email": "dev@example.com", "password": "correct horse"}).status_code == 200


def test_github_sign_in_needs_a_verified_primary_email(c, gh):
    uid = gh.add_user("noemail", "x@example.com", verified=False)
    r = _github_signin(c, gh, uid)
    assert r.status_code == 403 and "verified primary email" in r.json()["error"]["message"]


def test_github_sign_in_state_is_single_use_and_pkce_bound(c, gh):
    uid = gh.add_user("octo", "o@example.com")
    url = c.post("/strata/v1/github/signin").json()["authorization_url"]
    code, state = gh.authorize(url, uid)
    assert c.post("/strata/v1/github/callback", json={"state": state, "code": code}).status_code == 200
    code2, _ = gh.authorize(url, uid)
    r = c.post("/strata/v1/github/callback", json={"state": state, "code": code2})
    assert r.status_code == 401  # the state was used
    # A made-up state is refused before GitHub is asked anything.
    n = len(gh.requests)
    assert c.post("/strata/v1/github/callback", json={"state": "x" * 40, "code": code2}).status_code == 401
    assert len(gh.requests) == n
    # The code is bound to the PKCE challenge of its own state: another state's verifier fails.
    url_a = c.post("/strata/v1/github/signin").json()["authorization_url"]
    url_b = c.post("/strata/v1/github/signin").json()["authorization_url"]
    code_a, _ = gh.authorize(url_a, uid)
    r = c.post("/strata/v1/github/callback", json={"state": q(url_b)["state"], "code": code_a})
    assert r.status_code == 401


def test_tm_github_8_github_sign_in_takes_an_unconfirmed_sign_up_away_from_whoever_started_it(c, gh, gapp):
    """Someone signs up with the victim's address and a password of their choosing, and never
    confirms. When the address's owner signs in with GitHub (which verified the address), the
    account becomes theirs: the squatter's password and confirmation link stop working."""
    r = c.post("/strata/v1/signup", json={"email": "victim@example.com", "password": "squatter-password"})
    link_token = r.json()["delivery"]["link"].split("token=")[1]
    uid = gh.add_user("victim", "victim@example.com")
    r = _github_signin(c, gh, uid)
    assert r.status_code == 200
    assert c.post("/strata/v1/signin", json={"email": "victim@example.com",
                                             "password": "squatter-password"}).status_code == 401
    assert c.post("/strata/v1/verify", json={"token": link_token}).status_code == 422


def test_github_sign_in_still_requires_mfa_when_the_account_has_it(c, gh, gapp, monkeypatch):
    """GitHub is only the first factor: an account with two-factor sign-in gets the same challenge
    as after a password (completed at POST /signin/mfa), never a session; a locked account stays
    locked."""
    from control_plane.strata import accounts

    uid = gh.add_user("octo", "mfa@example.com")
    assert "session" in _github_signin(c, gh, uid).json()
    monkeypatch.setattr(accounts, "mfa_enabled", lambda db, account_id: True)
    r = _github_signin(c, gh, uid)
    body = r.json()
    assert r.status_code == 200 and body["mfa_required"] is True and body["challenge"].startswith("smc_")
    assert "session" not in body and "account" not in body
    # A made-up code doesn't finish it.
    assert c.post("/strata/v1/signin/mfa", json={"challenge": body["challenge"], "code": "000000"}).status_code == 401
    monkeypatch.setattr(accounts, "_locked", lambda acc: True)
    assert _github_signin(c, gh, uid).status_code == 401


def test_the_app_jwt_is_rs256_and_short_lived(gapp):
    from control_plane.strata.github import client

    tok = client.app_jwt(gapp.state.platform.settings)
    h64, c64, _ = tok.split(".")
    import base64

    pad = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
    head, claims = json.loads(pad(h64)), json.loads(pad(c64))
    assert head == {"alg": "RS256", "typ": "JWT"} and claims["iss"] == APP_ID
    assert claims["exp"] - claims["iat"] <= 600
    # The settings never show the private key or the secrets.
    text = repr(gapp.state.platform.settings)
    assert "PRIVATE KEY" not in text and WEBHOOK_SECRET not in text and CLIENT_SECRET not in text


def test_tm_github_6_only_the_operators_github_host_is_called_and_never_a_private_address(gapp, gh):
    """The GitHub URLs are operator configuration; tenants only choose names, which can't change the
    host or escape the path. A private address is refused unless CP_GITHUB_ALLOW_PRIVATE is set."""
    from control_plane import errors
    from control_plane.strata.github import client

    s = gapp.state.platform.settings
    for bad in ("acme/shop@evil.example", "acme/../../admin", "acme/shop/extra", "https://evil.example/a/b",
                "acme/shop?x=1", "acme/shop#x"):
        with pytest.raises(errors.InvalidRequest):
            client.check_repo(bad)
    for bad in ("../etc", "a/../../b", "/", "a?ref=x", "a#b", "a b", "a\\b", "."):
        with pytest.raises(errors.InvalidRequest):
            client.check_directory(bad)
    for bad in ("a..b", "-x", "x.lock", "a b", "x?y", "x#y", "a//b"):
        with pytest.raises(errors.InvalidRequest):
            client.check_branch(bad)
    internal = dataclasses.replace(s, github_api_url="https://127.0.0.1:9/api/v3")
    with pytest.raises(client.GitHubError, match="refused"):
        client.call(internal, "GET", "/meta")
    meta = dataclasses.replace(s, github_api_url="https://169.254.169.254/api/v3")
    with pytest.raises(client.GitHubError, match="refused"):
        client.call(meta, "GET", "/meta")
    # GitHub Enterprise Server's install URL.
    ghe = dataclasses.replace(s, github_oauth_url="https://ghe.example.com")
    assert client.install_url(ghe, "st").startswith("https://ghe.example.com/github-apps/strata-test/installations/new?")


def test_tm_github_7_installation_tokens_are_scoped_to_one_repository_and_cached_until_near_expiry(gapp, gh):
    from control_plane.strata.github import client

    s = gapp.state.platform.settings
    rid = gh.add_repo("acme/one")
    other = gh.add_repo("acme/two")
    inst = gh.install("acme", [], [rid, other])
    t1 = client.installation_token(s, str(inst), str(rid))
    assert gh.tokens[t1] == {"installation": inst, "repository_ids": [rid], "permissions": client.PERMISSIONS}
    assert client.PERMISSIONS == {"metadata": "read", "contents": "read", "pull_requests": "write", "checks": "write"}
    # The token for one repository can't read the other.
    gh.commit("acme/two", {"x.sql": "select 1"})
    with pytest.raises(client.GitHubError):
        client.Repo(s, str(inst), str(rid), "acme/two").branch_head("main")
    assert client.installation_token(s, str(inst), str(rid)) == t1  # cached
    clock.advance(56 * 60)  # within five minutes of the hour's expiry: a new one
    assert client.installation_token(s, str(inst), str(rid)) != t1
    # Only in memory: no token in the control plane's store.
    with gapp.state.platform.sessions() as db:
        from sqlalchemy import text

        for table in ("strata_github_connections", "strata_github_runs", "secrets"):
            rows = db.execute(text(f"select * from {table}")).all()
            assert t1 not in repr(rows)


# ---- the webhook (no engine needed) ---------------------------------------------------------------------

def test_tm_github_1_webhook_signatures_are_checked_before_anything_is_parsed(c, gh):
    body = json.dumps({"zen": "hi", "installation": {"id": 1}}).encode()
    # No signature, a wrong one, one made with another secret, and one for another body.
    for sig in (None, "sha256=" + "0" * 64, "sha1=abc",
                "sha256=" + hmac.new(b"other", body, hashlib.sha256).hexdigest()):
        h = {"X-GitHub-Event": "ping", "X-GitHub-Delivery": str(uuid.uuid4())}
        if sig:
            h["X-Hub-Signature-256"] = sig
        assert c.post("/strata/v1/github/webhook", content=body, headers=h).status_code == 401
    # Not JSON at all, but unsigned: refused for the signature, not parsed.
    r = c.post("/strata/v1/github/webhook", content=b"{not json", headers={"X-GitHub-Event": "push",
                                                                          "X-GitHub-Delivery": "d1"})
    assert r.status_code == 401
    assert deliver(c, "ping", {"zen": "hi"}).status_code == 200


def test_webhook_payloads_are_capped(c):
    big = b'{"a": "' + b"x" * (2 * 1024 ** 2 + 10) + b'"}'
    assert deliver(c, "push", None, raw=big).status_code == 413


def test_webhooks_for_unknown_installations_are_refused(c, gh):
    r = deliver(c, "push", {"ref": "refs/heads/main", "installation": {"id": 999999},
                            "repository": {"id": 5, "full_name": "x/y"}})
    assert r.status_code == 404
    # Installation events for an installation no project uses are accepted and ignored.
    assert deliver(c, "installation", {"action": "created", "installation": {"id": 999999}}).status_code == 202


# ---- connecting a project ------------------------------------------------------------------------------------

@needs_pg
def test_connect_a_repository_with_the_app(c, gapp, gh):
    w = World(c, gapp, gh)
    out = w.connect()
    assert out["status"] == "active" and out["repository"] == REPO and out["directory"] == "strata"
    assert out["production_branch"] == "main" and out["allow_forks"] is False and out["authorized_by"] == "octo"
    st = w.state()
    assert st["connection"]["repository_url"] == f"https://github.com/{REPO}"
    # The install URL is the App's, with a state.
    r = c.post(f"/strata/v1/projects/{w.pid}/github:connect", headers=w.h).json()
    assert r["install_url"].startswith("https://github.com/apps/strata-test/installations/new?state=")
    # Settings are validated.
    for bad in ({"directory": "../etc"}, {"directory": "/abs/../x"}, {"production_branch": "a..b"},
                {"repository_id": "123"}):
        body = {"repository_id": str(w.repo_id), **bad}
        assert c.put(f"/strata/v1/projects/{w.pid}/github", headers=w.h, json=body).status_code in (403, 422), bad
    # Disconnect.
    assert c.delete(f"/strata/v1/projects/{w.pid}/github", headers=w.h).status_code == 200
    assert w.state()["connection"] is None


@needs_pg
def test_tm_github_2_an_installation_the_owner_cant_reach_doesnt_connect(c, gapp, gh):
    """Someone else's installation ID (from a link, or guessed) connects nothing: the installation
    must be one the authorizing person's own GitHub user can reach."""
    w = World(c, gapp, gh)
    stranger = gh.add_user("mallory", None)
    other_repo = gh.add_repo("victim/secret-schema", private=True)
    victim_inst = gh.install("victim", [stranger], [other_repo])
    r = c.post(f"/strata/v1/projects/{w.pid}/github:connect", headers=w.h)
    install = q(r.json()["install_url"])
    r = c.post("/strata/v1/github/callback", headers=w.s, json={
        "state": install["state"], "installation_id": str(victim_inst), "setup_action": "install"})
    code, state = gh.authorize(r.json()["authorize_url"], w.uid)
    r = c.post("/strata/v1/github/callback", headers=w.s, json={"state": state, "code": code})
    assert r.status_code == 403 and "can't reach that installation" in r.json()["error"]["message"]
    # And a repository the owner didn't authorize can't be picked either.
    w.connect()
    r = c.put(f"/strata/v1/projects/{w.pid}/github", headers=w.h, json={"repository_id": str(other_repo)})
    assert r.status_code == 403


@needs_pg
def test_a_connect_link_works_only_for_the_account_that_started_it(c, gapp, gh):
    w = World(c, gapp, gh)
    r = c.post(f"/strata/v1/projects/{w.pid}/github:connect", headers=w.h)
    install = q(r.json()["install_url"])
    other = account(c, "other@example.com")
    r = c.post("/strata/v1/github/callback", headers=other, json={
        "state": install["state"], "installation_id": str(w.inst), "setup_action": "install"})
    assert r.status_code == 401
    # Not signed in at all.
    r = c.post("/strata/v1/github/callback", json={"state": install["state"], "installation_id": str(w.inst)})
    assert r.status_code == 401
    # The owner's still works, once.
    body = {"state": install["state"], "installation_id": str(w.inst), "setup_action": "install"}
    assert c.post("/strata/v1/github/callback", headers=w.s, json=body).status_code == 200
    assert c.post("/strata/v1/github/callback", headers=w.s, json=body).status_code == 401


@needs_pg
def test_only_owners_connect_and_other_orgs_see_nothing(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    other = World(c, gapp, gh, email="rival@example.com", login="rival", repo="rival/app")
    assert c.get(f"/strata/v1/projects/{w.pid}/github", headers=other.h).status_code in (403, 404)
    assert c.post(f"/strata/v1/projects/{w.pid}/github:connect", headers=other.h).status_code in (403, 404)
    assert c.delete(f"/strata/v1/projects/{w.pid}/github", headers=other.h).status_code in (403, 404)
    # The same repository can't be connected to a second project.
    gh.installations[other.inst]["repos"].append(w.repo_id)
    gh.installations[other.inst]["members"].add(other.uid)
    other.repo_id = w.repo_id
    with pytest.raises(AssertionError):
        other.connect()


# ---- push: migrations as code ----------------------------------------------------------------------------------

def _runs(app, pid):
    with app.state.platform.sessions() as db:
        return list(db.scalars(select(StrataGithubRun).where(StrataGithubRun.project_id == pid)
                               .order_by(StrataGithubRun.created_at)))


@needs_pg
def test_push_applies_migrations_once_in_order_and_reports_a_check_run(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    # Written out of order on purpose: they run by filename.
    files = mig(MIG1, MIG2)
    files = dict(reversed(list(files.items())))
    sha, r = w.push(files)
    assert r.status_code == 202 and "1 migration run" in r.json()["outcome"]
    run(gapp)
    (rn,) = _runs(gapp, w.pid)
    assert rn.status == "succeeded", rn.summary
    assert [x["status"] for x in rn.details["results"]] == ["applied", "applied"]
    r = w.sql("select version, name, commit_sha, length(sha256) from strata.schema_migrations order by version")
    assert r.json()["rows"] == [["20261126120000", "create_orders", sha, 64], ["20261126130000", "add_note", sha, 64]]
    assert w.sql("insert into orders (total, note) values (1, 'x') returning id").status_code == 200
    # The check run went from in progress to success on the pushed commit.
    checks = list(gh.repo(REPO)["checks"].values())
    assert len(checks) == 1 and checks[0]["head_sha"] == sha and checks[0]["conclusion"] == "success"
    assert checks[0]["output"]["title"] == "2 migrations applied"
    # The installation token was scoped to the repository with the least permissions.
    (tok,) = gh.tokens.values()
    assert tok["repository_ids"] == [w.repo_id]
    assert tok["permissions"] == {"metadata": "read", "contents": "read", "pull_requests": "write", "checks": "write"}
    # A later push runs only what is new; the same files aren't run again.
    sha2, _ = w.push(mig(MIG1, MIG2, MIG3))
    run(gapp)
    last = _runs(gapp, w.pid)[-1]
    assert last.status == "succeeded" and [x["status"] for x in last.details["results"]] == \
        ["skipped", "skipped", "applied"]
    assert len(w.sql("select 1 from strata.schema_migrations").json()["rows"]) == 3
    # Logged as strata-github, and visible in the console's state.
    logs = c.get(f"/v1/projects/{w.pid}/logs", params={"service": "strata-github"}, headers=w.h).json()["items"]
    assert len(logs) == 2 and all(e["attrs"]["source"] == "github" for e in logs)
    st = w.state()
    assert st["runs"][0]["status"] == "succeeded" and st["deliveries"][0]["event"] == "push"
    # A push to another branch does nothing.
    _, r = w.push(mig(MIG1), branch="feature")
    assert "nothing to do" in r.json()["outcome"]


@needs_pg
def test_a_changed_migration_is_a_failure_reported_and_alerted_not_run_again(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    w.push(mig(MIG1))
    run(gapp)
    sha, _ = w.push(mig(MIG1 + " -- edited", MIG2))
    run(gapp)
    last = _runs(gapp, w.pid)[-1]
    assert last.status == "failed" and "changed after it was applied" in last.summary
    assert [x["status"] for x in last.details["results"]] == ["changed"]
    # MIG2 wasn't run after the failure.
    assert w.sql("select column_name from information_schema.columns where table_name = 'orders' "
                 "and column_name = 'note'").json()["rows"] == []
    check = next(x for x in gh.repo(REPO)["checks"].values() if x["head_sha"] == sha)
    assert check["conclusion"] == "failure" and "CHANGED" in check["output"]["summary"]
    # The operation failed, and the failure raised an alert.
    op = c.get(f"/v1/operations/{last.operation_id}", headers=w.h).json()
    assert op["state"] == "failed"
    alerts = c.get(f"/v1/tenants/{w.org['id']}/alerts", headers=w.h).json()["items"]
    assert any(a["kind"] == "deployment_failed" and "changed after it was applied" in a["reason"] for a in alerts)
    logs = c.get(f"/v1/projects/{w.pid}/logs", params={"service": "strata-github", "level": "error"},
                 headers=w.h).json()["items"]
    assert logs


@needs_pg
def test_a_failing_migration_stops_the_run_and_retry_runs_it_again(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    bad = "create table t1 (id int); select 1/0;"
    sha, _ = w.push(mig(MIG1, bad, MIG3))
    run(gapp)
    last = _runs(gapp, w.pid)[-1]
    assert last.status == "failed"
    assert [x["status"] for x in last.details["results"]] == ["applied", "failed"]
    assert "division by zero" in last.details["results"][1]["error"]
    # Its own transaction rolled back: t1 doesn't exist; MIG3 didn't run.
    assert w.sql("select to_regclass('t1') is null, to_regclass('orders_total') is null").json()["rows"] == [[True, True]]
    # Retry (from the Operations page) runs the migrations again from the first not applied.
    r = c.post(f"/v1/operations/{last.operation_id}:retry", headers=w.h)
    assert r.status_code == 200, r.text
    run(gapp)
    with gapp.state.platform.sessions() as db:
        again = db.get(StrataGithubRun, last.id)
        assert again.status == "failed" and [x["status"] for x in again.details["results"]] == ["skipped", "failed"]


@needs_pg
def test_tm_github_3_migrations_run_as_the_project_owner_never_a_superuser(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    w.push(mig("create table whoami as select current_user as u, "
               "(select rolsuper from pg_roles where rolname = current_user) as su;",
               "create role attacker superuser;", names=["1_who", "2_escalate"]))
    run(gapp)
    last = _runs(gapp, w.pid)[-1]
    assert [x["status"] for x in last.details["results"]] == ["applied", "failed"]
    assert "permission denied" in last.details["results"][1]["error"]
    rows = w.sql("select u, su from whoami").json()["rows"]
    assert rows[0][0].startswith("o_") and rows[0][1] is False
    # Transaction control is refused: a file can't commit part of itself.
    w.push(mig("create table half (id int); commit; create table other (id int);", names=["3_commit"]))
    run(gapp)
    last = _runs(gapp, w.pid)[-1]
    assert last.status == "failed" and "one transaction" in last.details["results"][-1]["error"]
    assert w.sql("select to_regclass('half') is null").json()["rows"] == [[True]]


@needs_pg
def test_migration_files_are_checked_before_anything_runs(c, gapp, gh):
    from control_plane.strata.github import sync

    w = World(c, gapp, gh)
    w.connect()
    w.push({"strata/migrations/create_orders.sql": MIG1})
    run(gapp)
    assert "isn't named like a migration" in _runs(gapp, w.pid)[-1].summary
    w.push({"strata/migrations/1_a.sql": MIG1, "strata/migrations/1_b.sql": MIG2})
    run(gapp)
    assert "same version" in _runs(gapp, w.pid)[-1].summary
    w.push({"strata/migrations/1_big.sql": "-- " + "x" * (sync.MAX_FILE_BYTES + 1)})
    run(gapp)
    assert "larger than" in _runs(gapp, w.pid)[-1].summary
    assert w.sql("select to_regclass('strata.schema_migrations') is null").json()["rows"] == [[True]]
    # No migrations directory: nothing to do, and that's a success.
    w.push({"README.md": "hi"})
    run(gapp)
    assert _runs(gapp, w.pid)[-1].status == "succeeded"


@needs_pg
def test_tm_github_1_a_replayed_delivery_does_nothing(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    d = str(uuid.uuid4())
    sha, r = w.push(mig(MIG1), delivery=d)
    assert r.status_code == 202
    r = deliver(c, "push", {"ref": "refs/heads/main", "after": sha, "installation": {"id": w.inst},
                            "repository": {"id": w.repo_id, "full_name": REPO}}, delivery=d)
    assert r.status_code == 200 and r.json()["duplicate"] is True
    run(gapp)
    assert len(_runs(gapp, w.pid)) == 1


# ---- pull requests: preview branches ----------------------------------------------------------------------------

@needs_pg
def test_pull_request_gets_a_preview_branch_with_its_migrations_and_seed_and_one_comment(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    w.push(mig(MIG1))
    run(gapp)
    w.sql("insert into orders (total) values (100)")
    head = w.pr(7, mig(MIG1, MIG2, seed="insert into orders (total, note) values (5, 'seeded');"))
    run(gapp)
    br = w.branches()
    assert "pr-7" in br
    # The branch is a copy of main with the PR's new migration and the seed on top.
    rows = w.sql("select total, note from orders order by total", branch="pr-7").json()["rows"]
    assert rows == [["5", "seeded"], ["100", None]]
    # main is untouched.
    assert w.sql("select column_name from information_schema.columns where table_name = 'orders' "
                 "and column_name = 'note'").json()["rows"] == []
    comments = list(gh.repo(REPO)["comments"].values())
    assert len(comments) == 1 and "pr-7" in comments[0]["body"] and "Ready" in comments[0]["body"]
    assert f"{PUBLIC}/dashboard/org/{w.org['id']}/project/{w.pid}/branches#br-pr-7" in comments[0]["body"]
    check = next(x for x in gh.repo(REPO)["checks"].values() if x["head_sha"] == head)
    assert check["conclusion"] == "success" and check["name"] == "Strata preview branch"
    st = w.state()
    assert st["pulls"][0]["number"] == 7 and st["pulls"][0]["branch"] == "pr-7" and st["pulls"][0]["state"] == "open"
    # A new push to the PR resets the branch from main and updates the same comment.
    old_id = br["pr-7"].id
    w.pr(7, mig(MIG1, MIG2, MIG3), action="synchronize")
    run(gapp)
    br2 = w.branches()
    assert br2["pr-7"].id != old_id
    assert len(gh.repo(REPO)["comments"]) == 1
    assert w.sql("select count(*) from orders", branch="pr-7").json()["rows"] == [[1]]  # no seed this time
    assert w.sql("select to_regclass('orders_total') is not null", branch="pr-7").json()["rows"] == [[True]]
    # Closing the PR deletes the branch, and the comment says so.
    w.close_pr(7)
    run(gapp)
    assert "pr-7" not in w.branches()
    (comment,) = gh.repo(REPO)["comments"].values()
    assert "Deleted" in comment["body"]
    assert w.state()["pulls"][0]["state"] == "closed"


@needs_pg
def test_tm_github_5_nothing_secret_reaches_github(c, gapp, gh):
    """Repositories may be public: no API key, password, connection string or database value is
    ever sent to GitHub, even from an error that would echo one."""
    w = World(c, gapp, gh)
    w.connect()
    api = c.get(f"/strata/v1/projects/{w.pid}/api", headers=w.h).json()
    w.push(mig("create table secrets_t (v text unique); insert into secrets_t values ('PRODUCTION-VALUE-42');",
               names=["1_t"]))
    run(gapp)
    # A migration whose error would quote a value from the data.
    w.pr(3, mig("create table secrets_t (v text unique); insert into secrets_t values ('PRODUCTION-VALUE-42');",
                "select (select v from secrets_t)::int;", names=["1_t", "2_cast"]))
    run(gapp)
    run_ = _runs(gapp, w.pid)[-1]
    assert run_.status == "failed" and "22P02" in run_.details["results"][-1]["error"]
    with gapp.state.platform.sessions() as db:
        eps = list(db.scalars(select(Resource).where(Resource.project_id == w.pid, Resource.kind == "endpoint")))
        from control_plane.crypto import read_secret

        passwords = [read_secret(db, gapp.state.platform.vault, e.outputs["secret_refs"]["password"],
                                 tenant_id=e.tenant_id) for e in eps if e.outputs.get("secret_refs")]
    assert passwords
    sent = b"\n".join(gh.bodies()).decode(errors="replace")
    for secret in [api["anon_key"], api["service_role_key"], "PRODUCTION-VALUE-42", *passwords]:
        assert secret not in sent
    assert "postgresql://" not in sent
    assert "Connection details and API keys are in the Strata dashboard" in sent
    # The webhook secret, the App's key and the client secret never leave either.
    assert WEBHOOK_SECRET not in sent and "PRIVATE KEY" not in sent
    assert CLIENT_SECRET not in "".join(r["raw"].decode(errors="replace") for r in gh.requests
                                        if r["host"] != "github.com")


@needs_pg
def test_tm_github_4_pull_requests_from_forks_dont_run_by_default(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    fork = gh.add_repo("mallory/shop")
    head = w.pr(9, mig("create table pwned (id int);", names=["1_pwn"]), fork_repo_id=fork)
    run(gapp)
    assert "pr-9" not in w.branches()
    assert _runs(gapp, w.pid)[-1].status == "skipped"
    check = next(x for x in gh.repo(REPO)["checks"].values() if x["head_sha"] == head)
    assert check["conclusion"] == "neutral"
    assert not gh.repo(REPO)["comments"]
    # An owner can allow them.
    c.put(f"/strata/v1/projects/{w.pid}/github", headers=w.h, json={"repository_id": str(w.repo_id),
                                                                     "allow_forks": True})
    w.pr(9, mig("create table fine (id int);", names=["1_ok"]), action="synchronize", fork_repo_id=fork)
    run(gapp)
    assert "pr-9" in w.branches()


@needs_pg
def test_preview_branches_respect_the_plans_branch_limit(c, gapp, gh):
    w = World(c, gapp, gh)  # Free: 3 branches per database, main included
    w.connect()
    w.pr(1, mig(MIG1))
    w.pr(2, mig(MIG1))
    run(gapp)
    assert {"pr-1", "pr-2"} <= set(w.branches())
    head = w.pr(3, mig(MIG1))
    run(gapp)
    assert "pr-3" not in w.branches()
    last = _runs(gapp, w.pid)[-1]
    assert last.status == "limited" and "Branch limit reached" in last.summary
    check = next(x for x in gh.repo(REPO)["checks"].values() if x["head_sha"] == head)
    assert check["conclusion"] == "neutral" and check["output"]["title"] == "Branch limit reached"
    # Free branches expire (7 days at most), like any branch made on the Free plan.
    assert w.branches()["pr-1"].expires_at is not None
    # Closing one makes room.
    w.close_pr(1)
    run(gapp)
    w.pr(3, mig(MIG1), action="synchronize")
    run(gapp)
    assert "pr-3" in w.branches()


@needs_pg
def test_a_closed_pull_request_is_read_from_github_not_from_the_payload(c, gapp, gh):
    """A replayed or stale `opened` delivery for a PR that is closed now doesn't make a branch."""
    w = World(c, gapp, gh)
    w.connect()
    sha = gh.commit(REPO, mig(MIG1), branch=None)
    gh.open_pr(REPO, 4, sha)["state"] = "closed"
    deliver(c, "pull_request", {"action": "opened", "number": 4, "installation": {"id": w.inst},
                                "repository": {"id": w.repo_id, "full_name": REPO}})
    run(gapp)
    assert "pr-4" not in w.branches()


@needs_pg
def test_cross_org_isolation_a_delivery_only_reaches_the_connected_project(c, gapp, gh):
    a = World(c, gapp, gh)
    a.connect()
    b = World(c, gapp, gh, email="b@example.com", login="bee", repo="bee/app")
    b.connect()
    a.push(mig(MIG1))
    run(gapp)
    assert len(_runs(gapp, a.pid)) == 1 and _runs(gapp, b.pid) == []
    assert b.sql("select to_regclass('orders') is null").json()["rows"] == [[True]]
    # A delivery naming b's installation but a's repository reaches nobody.
    r = deliver(c, "push", {"ref": "refs/heads/main", "installation": {"id": b.inst},
                            "repository": {"id": a.repo_id, "full_name": REPO}})
    assert "no project is connected" in r.json()["outcome"]
    assert len(_runs(gapp, a.pid)) == 1
    assert c.get(f"/strata/v1/projects/{a.pid}/github", headers=b.h).status_code in (403, 404)


@needs_pg
def test_uninstalling_the_app_stops_the_project(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    deliver(c, "installation", {"action": "deleted", "installation": {"id": w.inst}})
    assert w.state()["connection"]["status"] == "removed"
    _, r = w.push(mig(MIG1))
    assert "no project is connected" in r.json()["outcome"]


@needs_pg
def test_github_outage_is_retried_not_failed(c, gapp, gh):
    w = World(c, gapp, gh)
    w.connect()
    gh.fail = [502, 502]
    w.push(mig(MIG1))
    run(gapp)
    assert _runs(gapp, w.pid)[-1].status == "succeeded"


# ---- GitHub Issues as an alert ticketing channel ----------------------------------------------------------

def test_github_issues_alert_channel_opens_comments_and_closes(client, dev, platform, run, gh, monkeypatch):
    from control_plane.observability import raise_alert

    owner = dev.verify(platform)
    rid = gh.add_repo("acme/ops")
    gh.pats["github_pat_SECRETfinegrained0001"] = rid
    r = client.post(f"/v1/tenants/{owner.tenant_id}/notification-channels", headers=owner.h, json={
        "kind": "github_issues", "config": {"repository": "acme/ops"},
        "secrets": {"token": "github_pat_SECRETfinegrained0001"}})
    assert r.status_code == 201, r.text
    assert r.json()["credentials_stored"] and "SECRET" not in json.dumps(r.json())
    for bad in ({"repository": "acme/../x"}, {"repository": "not a repo"}):
        assert client.post(f"/v1/tenants/{owner.tenant_id}/notification-channels", headers=owner.h, json={
            "kind": "github_issues", "config": bad, "secrets": {"token": "github_pat_x"}}).status_code == 422
    with platform.sessions() as db:
        a = raise_alert(db, tenant_id=owner.tenant_id, kind="incident", severity="critical", reason="lag is 40s",
                        action_required="Check the replica.")
        db.commit()
        aid = a.id
    run()
    (issue,) = gh.repo("acme/ops")["issues"].values()
    assert issue["title"].startswith("[CRITICAL]") and f"strata-{aid}" in issue["labels"]
    client.post(f"/v1/alerts/{aid}/actions", json={"action": "acknowledge", "note": "on it"}, headers=owner.h)
    run()
    assert issue["comments"] and "on it" in issue["comments"][-1]
    client.post(f"/v1/alerts/{aid}/actions", json={"action": "resolve"}, headers=owner.h)
    run()
    assert issue["state"] == "closed" and issue.get("state_reason") == "completed"
    tickets = client.get(f"/v1/alerts/{aid}", headers=owner.h).json().get("tickets") or []
    assert tickets and tickets[0]["url"].startswith("https://github.com/acme/ops/issues/")
    # The token only ever went to GitHub's API, as a header.
    assert all("SECRETfinegrained" not in r["raw"].decode(errors="replace") for r in gh.requests)
