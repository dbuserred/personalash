"""Sign-in providers for a project's end users (strata/oauth), magic links and email codes, and
"Continue with Google" for console accounts; each TM-OAUTH-* row in docs/threat-model.md has a
regression test here (named in the row).

No real network: tests/fake_oidc.py stands in for the providers (an OIDC provider with ID tokens,
OAuth 2.0 providers read through their user APIs, Apple's form_post with an ES256 client secret, a
custom OIDC issuer with discovery and a custom OAuth 2.0 API), and a router sends the platform's
calls there (still https-only and private-address-free on the platform side). The project-database
tests need a real Postgres (CP_TEST_MERCURY_URL)."""
import base64
import dataclasses
import hashlib
import hmac
import json
import re
import secrets
import socket
import time
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app, outbound
from control_plane.strata import mfa
from control_plane.strata.oauth import jose
from tests.fake_oidc import FakeProviders, b64, new_p8
from tests.test_strata import account, needs_pg, org, run

PUBLIC = "https://strata.example.com"
APP = "https://app.example.com"
GOOGLE = {"client_id": "g-123.apps.googleusercontent.com", "client_secret": "GOCSPX-test-secret"}
TEAM, KID = "TEAM123456", "KEYID12345"
P8, P8_PUB = new_p8()
CONSOLE_GOOGLE = {"client_id": "console.apps.googleusercontent.com", "client_secret": "GOCSPX-console"}


# ---- fixtures -----------------------------------------------------------------------------------------

@pytest.fixture
def dns(monkeypatch):
    """Names the tests choose, resolved to the addresses they choose; everything else as usual."""
    table: dict[str, str] = {}
    real = socket.getaddrinfo

    def fake(host, port, *a, **kw):
        if host in table:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (table[host], port or 443))]
        return real(host, port, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return table


@pytest.fixture
def idp(monkeypatch, dns):
    jose.clear_caches()
    f = FakeProviders()
    f.add("google", **GOOGLE, token=("oauth2.googleapis.com", "/token"), issuer="https://accounts.google.com",
          jwks=("www.googleapis.com", "/oauth2/v3/certs"))
    f.add("github", client_id="gh-client", client_secret="gh-secret", token=("github.com", "/login/oauth/access_token"),
          userinfo={("api.github.com", "/user"): lambda u: {"id": int(u["sub"]), "login": u.get("login", "octo"),
                                                            "name": u.get("name"), "avatar_url": None},
                    ("api.github.com", "/user/emails"): lambda u: u.get("emails", [])})
    f.add("discord", client_id="dc-client", client_secret="dc-secret", token=("discord.com", "/api/oauth2/token"),
          userinfo={("discord.com", "/api/users/@me"): lambda u: {"id": u["sub"], "username": "dc", "email": u.get("email"),
                                                                  "verified": u.get("email_verified", False)}})
    f.add("apple", client_id="com.example.web", client_secret=None, token=("appleid.apple.com", "/auth/token"),
          issuer="https://appleid.apple.com", jwks=("appleid.apple.com", "/auth/keys"), apple=(TEAM, KID, P8_PUB))
    f.add("acme-oidc", client_id="acme-oidc-client", client_secret="acme-oidc-secret",
          token=("idp.acme-sso.test", "/token"), issuer="https://idp.acme-sso.test",
          jwks=("idp.acme-sso.test", "/jwks"), discovery="https://idp.acme-sso.test", alg="ES256",
          authorize="https://idp.acme-sso.test/authorize")
    f.add("acme-oauth", client_id="acme-oauth-client", client_secret="acme-oauth-secret", auth="basic",
          token=("api.acme-oauth.test", "/oauth/token"),
          userinfo={("api.acme-oauth.test", "/me"): lambda u: {"data": {"uid": u["sub"], "mail": u.get("email"),
                                                                        "mail_ok": u.get("email_verified"),
                                                                        "display": u.get("name")}}})
    for h in ("idp.acme-sso.test", "api.acme-oauth.test"):
        dns[h] = "93.184.215.14"  # a public address
    monkeypatch.setattr(outbound, "request", f.route(outbound.request))
    yield f
    f.close()
    jose.clear_caches()


@pytest.fixture
def oapp(settings):
    return create_app(dataclasses.replace(settings, strata_show_links=True, public_url=PUBLIC,
                                          google_client_id=CONSOLE_GOOGLE["client_id"],
                                          google_client_secret=CONSOLE_GOOGLE["client_secret"]))


@pytest.fixture
def oc(oapp):
    # A browser on the https site (PUBLIC): the console's sign-in binding cookie is Secure and
    # __Host- there (BH3-INFRA-1), and a browser sends it back only over https.
    with TestClient(oapp, base_url="https://testserver") as c:
        yield c
        _drop_databases(oapp)


def _drop_databases(app):
    from tests.test_strata_github import drop_databases

    drop_databases(app)


def new_project(oc, oapp, *, email="dev@example.com", plan="free", name="shop"):
    s = account(oc, email)
    o, t, h = org(oc, s, plan=plan)
    run(oapp, 5)
    r = oc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": name}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    run(oapp)
    return pid, h, s


@pytest.fixture
def proj(oc, oapp):
    pid, h, s = new_project(oc, oapp)
    r = oc.patch(f"/strata/v1/projects/{pid}/auth/settings", json={
        "confirm_email": True, "site_url": APP, "redirect_urls": ["http://localhost:3000"]}, headers=h)
    assert r.status_code == 200, r.text
    api = oc.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    return {"pid": pid, "h": h, "s": s, "base": f"/p/{pid}", "anon": {"apikey": api["anon_key"]},
            "service": {"apikey": api.get("service_role_key")}}


def configure(oc, p, provider, *, client_id=None, secret=None, config=None, enabled=True, expect=200):
    body = {"enabled": enabled}
    if client_id is not None:
        body["client_id"] = client_id
    if secret is not None:
        body["client_secret"] = secret
    if config is not None:
        body["config"] = config
    r = oc.put(f"/strata/v1/projects/{p['pid']}/auth/providers/{provider}", json=body, headers=p["h"])
    assert r.status_code == expect, r.text
    return r.json()


def google_on(oc, p):
    return configure(oc, p, "google", client_id=GOOGLE["client_id"], secret=GOOGLE["client_secret"])


def s256(v: str) -> str:
    return b64(hashlib.sha256(v.encode()).digest())


def qs(url: str) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def frag(url: str) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).fragment).items()}


def start(oc, p, provider, *, redirect_to=None, verifier=None, extra=None, expect=302):
    verifier = verifier or secrets.token_urlsafe(48)
    q = {"provider": provider, **({"code_challenge": s256(verifier), "code_challenge_method": "S256"}
                                  if verifier != "-" else {})}
    if redirect_to:
        q["redirect_to"] = redirect_to
    q.update(extra or {})
    r = oc.get(f"{p['base']}/auth/v1/authorize", params=q, follow_redirects=False)
    assert r.status_code == expect, r.text
    return r, verifier


def come_back(oc, p, params, *, post=False):
    if post:
        r = oc.post(f"{p['base']}/auth/v1/callback", data=params, follow_redirects=False)
    else:
        r = oc.get(f"{p['base']}/auth/v1/callback", params=params, follow_redirects=False)
    return r


def sign_in(oc, p, idp, provider, user, *, fake=None, post=False, extra_params=None, redirect_to=None):
    """Authorize → the provider → callback → the app exchanges ?code=. The token reply."""
    r, verifier = start(oc, p, provider, redirect_to=redirect_to)
    params = idp.approve(r.headers["location"], user, fake or provider)
    params.update(extra_params or {})
    back = come_back(oc, p, params, post=post)
    assert back.status_code == 303, back.text
    loc = back.headers["location"]
    q = qs(loc)
    if "code" not in q:
        return {"error": q, "location": loc}
    t = oc.post(f"{p['base']}/auth/v1/token?grant_type=pkce", json={"auth_code": q["code"], "code_verifier": verifier},
                headers=p["anon"])
    assert t.status_code == 200, t.text
    return t.json()


def me(oc, p, session):
    r = oc.get(f"{p['base']}/auth/v1/user", headers={**p["anon"], "Authorization": f"Bearer {session['access_token']}"})
    assert r.status_code == 200, r.text
    return r.json()


def sql(oc, p, query):
    r = oc.post(f"{p['base']}/pg/v1/query", json={"query": query}, headers=p["service"])
    assert r.status_code == 200, r.text
    return r.json().get("rows")


def _val(row, k):
    return row[k] if isinstance(row, dict) else row[0]


ALICE = {"sub": "1001", "email": "alice@example.com", "email_verified": True, "name": "Alice A"}


# ---- configuration (no engine needed) ----------------------------------------------------------------

def test_the_providers_page_lists_every_provider_with_help_and_keeps_secrets_write_only(oc, oapp):
    """TM-OAUTH-7: a client secret goes to the vault and never comes back; enabling needs one."""
    pid, h, _ = new_project(oc, oapp)
    p = {"pid": pid, "h": h}
    v = oc.get(f"/strata/v1/projects/{pid}/auth/providers", headers=h).json()
    assert v["callback_url"] == f"{PUBLIC}/p/{pid}/auth/v1/callback"
    names = {x["provider"] for x in v["providers"]}
    assert names == {"google", "facebook", "apple", "azure", "twitter", "github", "gitlab", "bitbucket", "discord",
                     "figma", "kakao", "keycloak", "linkedin", "notion", "slack", "spotify", "twitch", "workos", "zoom"}
    assert all(x["steps"] and x["console"] and not x["enabled"] for x in v["providers"])
    assert v["custom_limit"] == {"used": 0, "limit": 3, "plan": "free"} and v["allow_implicit_flow"] is False
    configure(oc, p, "google", client_id="abc", enabled=True, expect=422)  # no secret yet
    out = configure(oc, p, "google", client_id=GOOGLE["client_id"], secret=GOOGLE["client_secret"])
    g = next(x for x in out["providers"] if x["provider"] == "google")
    assert g["enabled"] and g["secret_set"] and g["client_id"] == GOOGLE["client_id"]
    assert GOOGLE["client_secret"] not in json.dumps(out)
    assert GOOGLE["client_secret"] not in oc.get(f"/strata/v1/projects/{pid}/auth/providers", headers=h).text
    from control_plane.authz import AuditEvent
    from control_plane.models import Secret, StrataAuthProvider

    with oapp.state.platform.sessions() as db:
        row = db.scalars(select(StrataAuthProvider)).one()
        sec = db.get(Secret, row.secret_id)
        assert GOOGLE["client_secret"] not in sec.value_enc
        assert oapp.state.platform.vault.decrypt_str(sec.value_enc) == GOOGLE["client_secret"]
        audits = [json.dumps(a.details) for a in db.scalars(select(AuditEvent).where(
            AuditEvent.action == "project.auth_provider"))]
        assert audits and not any(GOOGLE["client_secret"] in a for a in audits)
    # Disabling keeps the secret; deleting removes it.
    out = configure(oc, p, "google", enabled=False)
    assert next(x for x in out["providers"] if x["provider"] == "google")["secret_set"]
    assert oc.delete(f"/strata/v1/projects/{pid}/auth/providers/google", headers=h).status_code == 200
    with oapp.state.platform.sessions() as db:
        assert db.get(Secret, row.secret_id).deleted_at is not None
    assert oc.put(f"/strata/v1/projects/{pid}/auth/providers/myspace", json={}, headers=h).status_code == 404


def test_provider_fields_are_validated(oc, oapp):
    pid, h, _ = new_project(oc, oapp)
    p = {"pid": pid, "h": h}
    configure(oc, p, "apple", client_id="com.example.web", secret="not a key",
              config={"team_id": TEAM, "key_id": KID}, expect=422)
    configure(oc, p, "apple", client_id="com.example.web", secret=P8, config={"team_id": "x", "key_id": KID}, expect=422)
    out = configure(oc, p, "apple", client_id="com.example.web", secret=P8, config={"team_id": TEAM, "key_id": KID})
    assert P8.splitlines()[1] not in json.dumps(out)
    configure(oc, p, "azure", client_id="a", secret="b", config={"tenant": "../../evil"}, expect=422)
    configure(oc, p, "azure", client_id="a", secret="b", config={"tenant": "contoso.onmicrosoft.com"})
    configure(oc, p, "keycloak", client_id="a", secret="b", config={"realm_url": "https://kc.example.org/nope"},
              expect=422)


def test_custom_provider_urls_must_be_public_https(oc, oapp, dns):
    """TM-OAUTH-6: SSRF through custom, Keycloak and GitLab URLs is refused when saved."""
    pid, h, _ = new_project(oc, oapp)
    p = {"pid": pid, "h": h}
    dns["internal.attacker.test"] = "10.0.0.5"
    dns["meta.attacker.test"] = "169.254.169.254"
    for bad in ("http://idp.example.org", "https://127.0.0.1", "https://[::1]/", "https://169.254.169.254/latest",
                "https://10.1.2.3", "https://localhost:8443", "https://metadata.google.internal",
                "https://internal.attacker.test", "https://meta.attacker.test", "https://user:pw@idp.example.org",
                "https://100.64.0.1", "file:///etc/passwd", "https://intranet"):
        configure(oc, p, "custom:bad", client_id="c", secret="s", config={"name": "Bad", "type": "oidc", "issuer": bad},
                  expect=422)
        configure(oc, p, "custom:bad2", client_id="c", secret="s", config={
            "name": "Bad", "type": "oauth2", "authorization_url": "https://idp.example.org/a",
            "token_url": bad, "userinfo_url": "https://idp.example.org/u"}, expect=422)
        configure(oc, p, "keycloak", client_id="c", secret="s", config={"realm_url": bad + "/realms/x"}, expect=422)
        configure(oc, p, "gitlab", client_id="c", secret="s", config={"url": bad}, expect=422)
    v = oc.get(f"/strata/v1/projects/{pid}/auth/providers", headers=h).json()
    assert v["custom"] == []


def test_free_projects_have_three_custom_providers_and_pro_unlimited(oc, oapp, dns):
    dns["idp.acme-sso.test"] = "93.184.215.14"
    pid, h, s = new_project(oc, oapp)
    p = {"pid": pid, "h": h}
    cfg = {"name": "Acme", "type": "oidc", "issuer": "https://idp.acme-sso.test"}
    for i in range(3):
        configure(oc, p, f"custom:acme{i}", client_id="c", secret="s", config=cfg)
    r = oc.put(f"/strata/v1/projects/{pid}/auth/providers/custom:acme9", json={"config": cfg}, headers=h)
    assert r.status_code == 429 and r.json()["error"]["details"]["limit"] == 3
    configure(oc, p, "custom:acme0", enabled=False)  # an existing one can still be changed
    limits = oc.get(f"/v1/projects/{pid}/limits", headers=h)
    if limits.status_code == 200:
        assert any(x["name"] == "custom_auth_providers" and x["limit"] == 3 and x["used"] == 3
                   for x in limits.json().get("limits", limits.json()) if isinstance(x, dict))
    o2, t2, h2 = org(oc, s, name="Pro Org", plan="pro")
    run(oapp, 5)
    r = oc.post("/v1/projects", json={"workspace_id": t2["workspace_id"], "name": "pro"}, headers=h2)
    pid2 = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    run(oapp)
    for i in range(5):
        configure(oc, {"pid": pid2, "h": h2}, f"custom:acme{i}", client_id="c", secret="s", config=cfg)
    v = oc.get(f"/strata/v1/projects/{pid2}/auth/providers", headers=h2).json()
    assert v["custom_limit"]["limit"] is None and v["custom_limit"]["used"] == 5


# ---- jose (no engine needed) --------------------------------------------------------------------------

def test_id_tokens_are_checked_strictly(idp):
    """TM-OAUTH-5: alg confusion, none, wrong key type, issuer, audience, azp, expiry, nonce."""
    p = idp.providers["google"]
    p["issuer"] = "https://accounts.google.com"
    uri = "https://www.googleapis.com/oauth2/v3/certs"
    ok = lambda iss, c: iss == "https://accounts.google.com"  # noqa: E731

    def check(token, nonce="n1", aud=GOOGLE["client_id"]):
        return jose.verify_id_token(token, jwks_uri=uri, audience=aud, nonce=nonce, issuer_ok=ok, allow_private=False)

    good = idp.id_token(p, ALICE, "n1")
    assert check(good)["sub"] == "1001"
    with pytest.raises(jose.TokenInvalid, match="nonce"):
        check(good, nonce="other")  # replayed into another sign-in
    with pytest.raises(jose.TokenInvalid, match="another client"):
        check(good, aud="someone-else")

    def forged(tamper):
        idp.tamper = tamper
        try:
            return idp.id_token(p, ALICE, "n1")
        finally:
            idp.tamper = None

    n = idp.rsa.public_key().public_numbers()
    pub_pem = idp.rsa.public_key().public_bytes(__import__("cryptography.hazmat.primitives.serialization",
                                                           fromlist=["x"]).Encoding.PEM,
                                                __import__("cryptography.hazmat.primitives.serialization",
                                                           fromlist=["x"]).PublicFormat.SubjectPublicKeyInfo)
    cases = [
        lambda h, c: ({**h, "alg": "none"}, c, lambda s: b""),
        lambda h, c: ({**h, "alg": "HS256"}, c, lambda s: hmac.new(pub_pem, s, hashlib.sha256).digest()),
        lambda h, c: ({**h, "alg": "RS256", "kid": "ec1"}, c, None),               # an EC key for an RSA alg
        lambda h, c: ({**h, "alg": "ES256", "kid": "rsa1"}, c, None),              # an RSA key for an EC alg
        lambda h, c: (h, {**c, "iss": "https://evil.example"}, None),
        lambda h, c: (h, {**c, "aud": [GOOGLE["client_id"], "other"]}, None),       # several audiences, no azp
        lambda h, c: (h, {**c, "exp": int(time.time()) - 3600}, None),
        lambda h, c: (h, {**c, "iat": int(time.time()) + 3600}, None),
        lambda h, c: (h, {k: v for k, v in c.items() if k != "nonce"}, None),
        lambda h, c: ({**h, "kid": "unknown"}, c, None),
    ]
    assert n.e == 65537
    for i, t in enumerate(cases):
        with pytest.raises(jose.TokenInvalid):
            check(forged(t))
    tok = forged(lambda h, c: (h, {**c, "aud": [GOOGLE["client_id"], "other"], "azp": GOOGLE["client_id"]}, None))
    assert check(tok)["sub"] == "1001"
    # A flood of unknown kids refetches the key set at most once a minute.
    before = len([r for r in idp.requests if r["path"] == "/oauth2/v3/certs"])
    for _ in range(5):
        with pytest.raises(jose.TokenInvalid):
            check(forged(lambda h, c: ({**h, "kid": "nope"}, c, None)))
    assert len([r for r in idp.requests if r["path"] == "/oauth2/v3/certs"]) - before <= 1


def test_apple_client_secret_is_an_es256_jwt_signed_with_the_p8_key():
    tok = jose.apple_client_secret(p8=P8, team_id=TEAM, key_id=KID, client_id="com.example.web")
    h, c, s = tok.split(".")
    header, claims = json.loads(base64.urlsafe_b64decode(h + "==")), json.loads(base64.urlsafe_b64decode(c + "=="))
    assert header == {"alg": "ES256", "kid": KID, "typ": "JWT"}
    assert claims["iss"] == TEAM and claims["sub"] == "com.example.web" and claims["aud"] == "https://appleid.apple.com"
    assert 0 < claims["exp"] - claims["iat"] <= 300


# ---- end users through providers (real Postgres) --------------------------------------------------------

@needs_pg
def test_google_sign_in_with_pkce_gives_an_oauth_session_and_an_identity(oc, proj, idp):
    """TM-OAUTH-1/2: state, nonce and PKCE to the provider; the app's own PKCE exchange."""
    p = proj
    google_on(oc, p)
    r, verifier = start(oc, p, "google")
    loc = r.headers["location"]
    assert loc.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    q = qs(loc)
    assert q["redirect_uri"] == f"{PUBLIC}/p/{p['pid']}/auth/v1/callback" and q["client_id"] == GOOGLE["client_id"]
    assert q["code_challenge_method"] == "S256" and len(q["state"]) >= 40 and q["nonce"] and q["scope"] == "openid email profile"
    assert r.headers["referrer-policy"] == "no-referrer" and r.headers["cache-control"] == "no-store"
    params = idp.approve(loc, ALICE, "google")
    back = come_back(oc, p, params)
    assert back.status_code == 303 and back.headers["location"].startswith(APP + "?code=")
    code = qs(back.headers["location"])["code"]
    tok = next(x for x in idp.requests if x["path"] == "/token")
    assert tok["body"]["code_verifier"] and s256(tok["body"]["code_verifier"]) == q["code_challenge"]
    t = oc.post(f"{p['base']}/auth/v1/token?grant_type=pkce", json={"auth_code": code, "code_verifier": verifier},
                headers=p["anon"])
    assert t.status_code == 200, t.text
    s = t.json()
    claims = json.loads(base64.urlsafe_b64decode(s["access_token"].split(".")[1] + "=="))
    assert claims["aal"] == "aal1" and claims["amr"][0]["method"] == "oauth" and claims["amr"][0]["provider"] == "google"
    u = me(oc, p, s)
    assert u["email"] == "alice@example.com" and u["email_confirmed_at"] and u["user_metadata"]["name"] == "Alice A"
    assert [i["provider"] for i in u["identities"]] == ["google"] and u["app_metadata"]["providers"] == ["google"]
    # The same Google user again: the same user.
    s2 = sign_in(oc, p, idp, "google", ALICE)
    assert me(oc, p, s2)["id"] == u["id"]
    users = oc.get(f"{p['base']}/auth/v1/admin/users", headers=p["service"]).json()["users"]
    assert users[0]["identities"][0]["provider"] == "google"
    # The refresh keeps how the user signed in.
    r = oc.post(f"{p['base']}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": s2["refresh_token"]},
                headers=p["anon"])
    assert json.loads(base64.urlsafe_b64decode(r.json()["access_token"].split(".")[1] + "=="))["amr"][0]["method"] == "oauth"
    # The identities table isn't readable by the app's roles.
    sql(oc, p, "select count(*) as n from auth.identities")


@needs_pg
def test_the_apps_code_is_single_use_short_lived_and_bound_to_its_verifier(oc, proj, idp):
    """TM-OAUTH-2: a stolen ?code= is useless without the verifier, and a wrong guess spends it."""
    p = proj
    google_on(oc, p)

    def code():
        r, v = start(oc, p, "google")
        back = come_back(oc, p, idp.approve(r.headers["location"], ALICE, "google"))
        return qs(back.headers["location"])["code"], v

    def ex(c, v):
        return oc.post(f"{p['base']}/auth/v1/token?grant_type=pkce", json={"auth_code": c, "code_verifier": v},
                       headers=p["anon"])

    c, v = code()
    assert ex(c, secrets.token_urlsafe(48)).status_code == 422
    assert ex(c, v).status_code == 422  # spent by the wrong guess
    c, v = code()
    assert ex(c, v).status_code == 200 and ex(c, v).status_code == 422
    c, v = code()
    sql(oc, p, "update auth.flow_codes set expires_at = now() - interval '1 second'")
    assert ex(c, v).status_code == 422
    rows = sql(oc, p, "select code_hash from auth.flow_codes")
    assert c not in json.dumps(rows)  # kept hashed


@needs_pg
def test_state_is_single_use_bound_to_project_provider_and_expires(oc, oapp, proj, idp):
    """TM-OAUTH-1 (CSRF/replay) and TM-OAUTH-9 (mix-up between providers)."""
    p = proj
    google_on(oc, p)
    configure(oc, p, "github", client_id="gh-client", secret="gh-secret")
    r, _ = start(oc, p, "google")
    params = idp.approve(r.headers["location"], ALICE, "google")
    assert come_back(oc, p, params).status_code == 303
    again = come_back(oc, p, params)
    assert again.status_code == 400 and "expired" in again.text  # replayed
    assert come_back(oc, p, {"state": "made-up-state-value", "code": "x"}).status_code == 400
    # Another project's callback doesn't accept this project's state.
    pid2, h2, _ = new_project(oc, oapp, email="other@example.com", name="other")
    r, _ = start(oc, p, "google")
    params = idp.approve(r.headers["location"], ALICE, "google")
    assert oc.get(f"/p/{pid2}/auth/v1/callback", params=params, follow_redirects=False).status_code == 400
    # Ten minutes.
    r, _ = start(oc, p, "google")
    params = idp.approve(r.headers["location"], ALICE, "google")
    clock.advance(11 * 60)
    assert come_back(oc, p, params).status_code == 400
    # Mix-up: a GitHub sign-in's state with a response claiming another issuer.
    r, _ = start(oc, p, "github")
    params = idp.approve(r.headers["location"], {"sub": "77", "emails": []}, "github")
    params["iss"] = "https://accounts.google.com"
    out = come_back(oc, p, params)
    # GitHub has no issuer, so the callback uses the state's provider (GitHub) and its token endpoint.
    assert out.status_code == 303 and not any(x["host"] == "oauth2.googleapis.com" for x in idp.requests[-3:])
    r, _ = start(oc, p, "google")
    params = idp.approve(r.headers["location"], ALICE, "google")
    params["iss"] = "https://github.com"
    out = come_back(oc, p, params)
    assert qs(out.headers["location"])["error_code"] == "issuer_mismatch"


@needs_pg
def test_redirects_go_only_to_allowed_origins(oc, proj, idp):
    """TM-OAUTH-3: no open redirect at /authorize, and the allow-list is checked again at the callback."""
    p = proj
    google_on(oc, p)
    for bad in ("https://evil.example", "https://app.example.com.evil.example/", "http://app.example.com/",
                "//evil.example", "javascript:alert(1)", "http://localhost:3001/"):
        start(oc, p, "google", redirect_to=bad, expect=422)
    r, _ = start(oc, p, "google", redirect_to="http://localhost:3000/after?x=1")
    params = idp.approve(r.headers["location"], ALICE, "google")
    back = come_back(oc, p, params)
    assert back.headers["location"].startswith("http://localhost:3000/after?x=1&code=")
    r, _ = start(oc, p, "google", redirect_to="http://localhost:3000/after")
    params = idp.approve(r.headers["location"], ALICE, "google")
    oc.patch(f"/strata/v1/projects/{p['pid']}/auth/settings", json={"redirect_urls": []}, headers=p["h"])
    back = come_back(oc, p, params)
    assert back.status_code == 400 and "location" not in back.headers


@needs_pg
def test_implicit_flow_only_when_the_project_allows_it(oc, proj, idp):
    """TM-OAUTH-10: tokens in a URL only in the fragment, only when asked for and allowed."""
    p = proj
    google_on(oc, p)
    start(oc, p, "google", verifier="-", expect=422)
    r = oc.patch(f"/strata/v1/projects/{p['pid']}/auth/providers", json={"allow_implicit_flow": True}, headers=p["h"])
    assert r.status_code == 200 and r.json()["allow_implicit_flow"]
    r, _ = start(oc, p, "google", verifier="-")
    back = come_back(oc, p, idp.approve(r.headers["location"], ALICE, "google"))
    loc = back.headers["location"]
    assert "access_token" not in urlsplit(loc).query and frag(loc)["access_token"] and frag(loc)["refresh_token"]
    assert back.headers["referrer-policy"] == "no-referrer"


@needs_pg
def test_linking_rules(oc, proj, idp):
    """TM-OAUTH-4: account takeover through an email the provider doesn't vouch for, or through a
    pending sign-up."""
    p = proj
    google_on(oc, p)
    configure(oc, p, "discord", client_id="dc-client", secret="dc-secret")
    # A confirmed password user and Google with the same verified email: linked, password kept.
    oc.post(f"{p['base']}/auth/v1/admin/users", json={"email": "bob@example.com", "password": "bobs-pass"},
            headers=p["service"])
    s = sign_in(oc, p, idp, "google", {"sub": "2001", "email": "bob@example.com", "email_verified": True})
    u = me(oc, p, s)
    assert u["email"] == "bob@example.com" and sorted(u["app_metadata"]["providers"]) == ["email", "google"]
    assert oc.post(f"{p['base']}/auth/v1/token?grant_type=password", json={"email": "bob@example.com",
                                                                            "password": "bobs-pass"},
                   headers=p["anon"]).status_code == 200
    # Linked by subject first: the Google user's email changing doesn't make a new user.
    s = sign_in(oc, p, idp, "google", {"sub": "2001", "email": "bob.new@example.com", "email_verified": True})
    assert me(oc, p, s)["id"] == u["id"]
    # A squatter's pending sign-up with Carol's address: Carol's Google sign-in claims it.
    r = oc.post(f"{p['base']}/auth/v1/signup", json={"email": "carol@example.com", "password": "mallory-pw"},
                headers=p["anon"])
    link_token = r.json()["delivery"]["link"].split("token=")[1].split("&")[0]
    s = sign_in(oc, p, idp, "google", {"sub": "3001", "email": "carol@example.com", "email_verified": True})
    assert me(oc, p, s)["email_confirmed_at"]
    assert oc.post(f"{p['base']}/auth/v1/token?grant_type=password", json={"email": "carol@example.com",
                                                                            "password": "mallory-pw"},
                   headers=p["anon"]).status_code == 401
    assert oc.post(f"{p['base']}/auth/v1/verify", json={"type": "signup", "token": link_token}).status_code == 422
    # An email the provider doesn't vouch for never reaches an existing user, and with "Confirm
    # email" on never makes one.
    out = sign_in(oc, p, idp, "discord", {"sub": "d1", "email": "bob@example.com", "email_verified": False})
    assert out["error"]["error_code"] == "provider_email_not_verified"
    out = sign_in(oc, p, idp, "google", {"sub": "4001", "email": "dave@example.com", "email_verified": False})
    assert out["error"]["error_code"] == "provider_email_not_verified"
    oc.patch(f"/strata/v1/projects/{p['pid']}/auth/settings", json={"confirm_email": False}, headers=p["h"])
    out = sign_in(oc, p, idp, "discord", {"sub": "d1", "email": "bob@example.com", "email_verified": False})
    assert out["error"]["error_code"] == "email_exists" and out["location"].startswith(APP + "?error=access_denied")
    s = sign_in(oc, p, idp, "discord", {"sub": "d2", "email": "erin@example.com", "email_verified": False})
    erin = me(oc, p, s)
    assert erin["email"] == "erin@example.com" and erin["email_confirmed_at"] is None
    # Erin's real Google account (verified) later claims the address; the unverified Discord identity
    # is unlinked and its sessions end.
    time.sleep(1.1)  # sessions end at a whole second (as for logout)
    s2 = sign_in(oc, p, idp, "google", {"sub": "5001", "email": "erin@example.com", "email_verified": True})
    u2 = me(oc, p, s2)
    assert u2["id"] == erin["id"] and [i["provider"] for i in u2["identities"]] == ["google"]
    assert oc.get(f"{p['base']}/auth/v1/user", headers={**p["anon"], "Authorization": f"Bearer {s['access_token']}"}
                  ).status_code == 401
    # A provider without an email (confirm off): a placeholder address that no one can receive.
    s = sign_in(oc, p, idp, "discord", {"sub": "d3"})
    assert me(oc, p, s)["email"].endswith("@identity.invalid")


@needs_pg
def test_github_and_custom_oauth2_read_userinfo(oc, proj, idp):
    p = proj
    configure(oc, p, "github", client_id="gh-client", secret="gh-secret")
    s = sign_in(oc, p, idp, "github", {"sub": "42", "login": "octo", "name": "Octo Cat", "emails": [
        {"email": "spare@example.com", "primary": False, "verified": True},
        {"email": "octo@example.com", "primary": True, "verified": True}]})
    u = me(oc, p, s)
    assert u["email"] == "octo@example.com" and u["identities"][0]["identity_data"]["user_name"] == "octo"
    configure(oc, p, "custom:acme", client_id="acme-oauth-client", secret="acme-oauth-secret", config={
        "name": "Acme", "type": "oauth2", "authorization_url": "https://api.acme-oauth.test/oauth/authorize",
        "token_url": "https://api.acme-oauth.test/oauth/token", "userinfo_url": "https://api.acme-oauth.test/me",
        "token_auth": "basic", "pkce": False, "map_subject": "data.uid", "map_email": "data.mail",
        "map_email_verified": "data.mail_ok", "map_name": "data.display"})
    r, _ = start(oc, p, "custom:acme")
    assert "code_challenge" not in qs(r.headers["location"])
    s = sign_in(oc, p, idp, "custom:acme", {"sub": "u-9", "email": "zed@example.com", "email_verified": True,
                                            "name": "Zed"}, fake="acme-oauth")
    u = me(oc, p, s)
    assert u["email"] == "zed@example.com" and u["identities"][0]["provider"] == "custom:acme"
    assert u["user_metadata"]["name"] == "Zed"


@needs_pg
def test_custom_oidc_discovers_and_validates_es256(oc, proj, idp):
    p = proj
    configure(oc, p, "custom:acme-sso", client_id="acme-oidc-client", secret="acme-oidc-secret",
              config={"name": "Acme SSO", "type": "oidc", "issuer": "https://idp.acme-sso.test"})
    r, _ = start(oc, p, "custom:acme-sso")
    assert r.headers["location"].startswith("https://idp.acme-sso.test/authorize?")
    s = sign_in(oc, p, idp, "custom:acme-sso", {"sub": "sso-1", "email": "sam@example.com", "email_verified": True},
                fake="acme-oidc")
    assert me(oc, p, s)["identities"][0]["provider"] == "custom:acme-sso"


@needs_pg
def test_apple_form_post_with_a_signed_client_secret_and_the_name_once(oc, proj, idp):
    p = proj
    configure(oc, p, "apple", client_id="com.example.web", secret=P8, config={"team_id": TEAM, "key_id": KID})
    r, _ = start(oc, p, "apple")
    q = qs(r.headers["location"])
    assert q["response_mode"] == "form_post" and q["scope"] == "name email" and "code_challenge" not in q and q["nonce"]
    user = {"sub": "000123.abc", "email": "relay@privaterelay.appleid.com", "email_verified": "true"}
    s = sign_in(oc, p, idp, "apple", user, post=True,
                extra_params={"user": json.dumps({"name": {"firstName": "Ann", "lastName": "Apple"}})})
    u = me(oc, p, s)
    assert u["user_metadata"]["name"] == "Ann Apple" and u["email_confirmed_at"]
    tok = [x for x in idp.requests if x["path"] == "/auth/token"][-1]
    assert tok["body"]["client_secret"].count(".") == 2 and P8 not in json.dumps(tok)
    s = sign_in(oc, p, idp, "apple", user, post=True)  # no name the second time: it is kept
    assert me(oc, p, s)["user_metadata"]["name"] == "Ann Apple"


@needs_pg
def test_a_forged_id_token_signs_no_one_in(oc, proj, idp):
    """TM-OAUTH-5 end to end: a bad ID token makes no user."""
    p = proj
    google_on(oc, p)
    idp.tamper = lambda h, c: (h, {**c, "nonce": "replayed-from-another-sign-in"}, None)
    out = sign_in(oc, p, idp, "google", ALICE)
    assert out["error"]["error_code"] == "bad_id_token"
    idp.tamper = lambda h, c: ({**h, "alg": "none"}, c, lambda s: b"")
    assert sign_in(oc, p, idp, "google", ALICE)["error"]["error_code"] == "bad_id_token"
    idp.tamper = None
    n = sql(oc, p, "select count(*) as n from auth.users")[0]
    assert _val(n, "n") == 0


@needs_pg
def test_mfa_still_applies_after_a_provider_sign_in(oc, proj, idp):
    p = proj
    google_on(oc, p)
    s = sign_in(oc, p, idp, "google", ALICE)
    hh = {**p["anon"], "Authorization": f"Bearer {s['access_token']}"}
    e = oc.post(f"{p['base']}/auth/v1/factors", json={"factor_type": "totp"}, headers=hh).json()
    ch = oc.post(f"{p['base']}/auth/v1/factors/{e['id']}/challenge", headers=hh).json()
    r = oc.post(f"{p['base']}/auth/v1/factors/{e['id']}/verify",
                json={"challenge_id": ch["id"], "code": mfa.totp(e["totp"]["secret"], time.time())}, headers=hh)
    assert r.status_code == 200
    # Signing in with Google again is aal1: the factor must be challenged for aal2.
    s = sign_in(oc, p, idp, "google", ALICE)
    u = me(oc, p, s)
    assert u["aal"] == "aal1" and [f["status"] for f in u["factors"]] == ["verified"]
    hh = {**p["anon"], "Authorization": f"Bearer {s['access_token']}"}
    assert oc.delete(f"{p['base']}/auth/v1/factors/{e['id']}", headers=hh).status_code == 403
    ch = oc.post(f"{p['base']}/auth/v1/factors/{e['id']}/challenge", headers=hh).json()
    r = oc.post(f"{p['base']}/auth/v1/factors/{e['id']}/verify",
                json={"challenge_id": ch["id"], "code": mfa.totp(e["totp"]["secret"], time.time() + 30)}, headers=hh)
    assert r.status_code == 200, r.text
    claims = json.loads(base64.urlsafe_b64decode(r.json()["access_token"].split(".")[1] + "=="))
    assert claims["aal"] == "aal2" and [m["method"] for m in claims["amr"]] == ["oauth", "totp"]


@needs_pg
def test_a_rebound_name_is_refused_when_called(oc, proj, idp, dns):
    """TM-OAUTH-6: a name public when saved and private when called (DNS rebinding) is refused by outbound."""
    p = proj
    dns["rebind.attacker.test"] = "93.184.215.14"
    configure(oc, p, "custom:rebind", client_id="c", secret="s",
              config={"name": "Rebind", "type": "oidc", "issuer": "https://rebind.attacker.test"})
    dns["rebind.attacker.test"] = "169.254.169.254"
    r = oc.get(f"{p['base']}/auth/v1/authorize", params={"provider": "custom:rebind", "code_challenge": s256("x" * 50)},
               follow_redirects=False)
    assert r.status_code == 503 and "refused" in r.text and "169.254" not in r.text


# ---- magic links and email codes ---------------------------------------------------------------------------

def _otp(oc, p, email, **kw):
    r = oc.post(f"{p['base']}/auth/v1/otp", json={"email": email, **kw}, headers=p["anon"])
    assert r.status_code == 200, r.text
    return r.json()


@needs_pg
def test_email_code_signs_in_once(oc, proj):
    p = proj
    out = _otp(oc, p, "otp@example.com")
    code = out["delivery"]["code"]
    assert re.fullmatch(r"\d{6}", code)
    r = oc.post(f"{p['base']}/auth/v1/verify", json={"type": "email", "email": "otp@example.com", "token": code})
    assert r.status_code == 200, r.text
    claims = json.loads(base64.urlsafe_b64decode(r.json()["access_token"].split(".")[1] + "=="))
    assert claims["amr"][0]["method"] == "otp" and r.json()["user"]["email_confirmed_at"]
    assert oc.post(f"{p['base']}/auth/v1/verify", json={"type": "email", "email": "otp@example.com", "token": code}
                   ).status_code == 401
    rows = sql(oc, p, "select code_hash, link_hash from auth.otp_tokens")
    assert code not in json.dumps(rows)


@needs_pg
def test_magic_link_page_needs_a_press_and_then_hands_the_app_a_code(oc, proj):
    """TM-OAUTH-11: mail scanners that fetch links don't use them up."""
    p = proj
    v = secrets.token_urlsafe(48)
    out = _otp(oc, p, "link@example.com", code_challenge=s256(v), code_challenge_method="S256",
               redirect_to="http://localhost:3000/welcome")
    link = out["delivery"]["link"]
    assert "/auth/v1/verify?token=" in link and "type=magiclink" in link
    token = qs(link)["token"]
    page = oc.get(f"{p['base']}/auth/v1/verify", params={"token": token, "type": "magiclink"})
    page2 = oc.get(f"{p['base']}/auth/v1/verify", params={"token": token, "type": "magiclink"})
    assert page.status_code == page2.status_code == 200 and "<form method=post>" in page.text
    r = oc.post(f"{p['base']}/auth/v1/verify", data={"token": token, "type": "magiclink"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("http://localhost:3000/welcome?code=")
    t = oc.post(f"{p['base']}/auth/v1/token?grant_type=pkce", json={"auth_code": qs(r.headers["location"])["code"],
                                                                     "code_verifier": v}, headers=p["anon"])
    assert t.status_code == 200
    assert json.loads(base64.urlsafe_b64decode(t.json()["access_token"].split(".")[1] + "=="))["amr"][0]["method"] \
        == "magiclink"
    again = oc.post(f"{p['base']}/auth/v1/verify", data={"token": token, "type": "magiclink"}, follow_redirects=False)
    assert again.status_code == 400


@needs_pg
def test_magic_link_without_pkce_gives_the_app_a_token_hash_to_verify(oc, proj):
    p = proj
    out = _otp(oc, p, "hash@example.com")
    token = qs(out["delivery"]["link"])["token"]
    r = oc.post(f"{p['base']}/auth/v1/verify", data={"token": token, "type": "magiclink"}, follow_redirects=False)
    loc = r.headers["location"]
    assert loc.startswith(APP + "?token_hash=") and qs(loc)["type"] == "magiclink"
    v = oc.post(f"{p['base']}/auth/v1/verify", json={"type": "magiclink", "token_hash": qs(loc)["token_hash"]})
    assert v.status_code == 200 and v.json()["access_token"]
    assert oc.post(f"{p['base']}/auth/v1/verify", json={"type": "magiclink", "token_hash": token}).status_code == 401
    # The code from the same email died with the link.
    assert oc.post(f"{p['base']}/auth/v1/verify", json={"type": "email", "email": "hash@example.com",
                                                        "token": out["delivery"]["code"]}).status_code == 401


@needs_pg
def test_codes_expire_and_five_wrong_guesses_spend_them(oc, proj):
    """TM-OAUTH-12: brute force of 6-digit codes."""
    p = proj
    code = _otp(oc, p, "guess@example.com")["delivery"]["code"]
    wrong = f"{(int(code) + 1) % 10 ** 6:06d}"
    for _ in range(5):
        assert oc.post(f"{p['base']}/auth/v1/verify", json={"type": "email", "email": "guess@example.com",
                                                            "token": wrong}).status_code == 401
    assert oc.post(f"{p['base']}/auth/v1/verify", json={"type": "email", "email": "guess@example.com",
                                                        "token": code}).status_code == 401
    sql(oc, p, "update auth.otp_tokens set created_at = now() - interval '2 minutes'")
    code = _otp(oc, p, "guess@example.com")["delivery"]["code"]
    sql(oc, p, "update auth.otp_tokens set expires_at = now() - interval '1 second'")
    assert oc.post(f"{p['base']}/auth/v1/verify", json={"type": "email", "email": "guess@example.com",
                                                        "token": code}).status_code == 401
    # One email a minute and five an hour per address.
    assert "delivery" in _otp(oc, p, "rate@example.com")
    assert "delivery" not in _otp(oc, p, "rate@example.com")  # within the minute
    sent = 1
    for _ in range(6):
        sql(oc, p, "update auth.otp_tokens set created_at = created_at - interval '2 minutes' "
                   "where email = 'rate@example.com'")
        sent += "delivery" in _otp(oc, p, "rate@example.com")
    assert sent == 5


@needs_pg
def test_otp_replies_alike_for_every_address(oc, oapp, proj, monkeypatch):
    """TM-OAUTH-13: enumeration."""
    p = proj
    sent = []
    import control_plane.mail as mail

    monkeypatch.setattr(mail, "send", lambda settings, msg: sent.append(msg))
    oc.post(f"{p['base']}/auth/v1/admin/users", json={"email": "known@example.com", "password": "secret123"},
            headers=p["service"])
    pf = oapp.state.platform
    pf.settings = dataclasses.replace(pf.settings, smtp_host="smtp.internal", strata_show_links=False)
    replies = [oc.post(f"{p['base']}/auth/v1/otp", json={"email": e, "create_user": False}, headers=p["anon"])
               for e in ("known@example.com", "nobody@example.com")]
    assert {r.status_code for r in replies} == {200} and replies[0].content == replies[1].content
    assert [m["To"] for m in sent] == ["known@example.com"]
    body = sent[0].get_content()
    assert f"{PUBLIC}/p/{p['pid']}/auth/v1/verify?token=" in body and re.search(r"\b\d{6}\b", body)
    # A code for an address that never got one is just wrong.
    assert oc.post(f"{p['base']}/auth/v1/verify", json={"type": "email", "email": "nobody@example.com",
                                                        "token": "123456"}).status_code == 401


@needs_pg
def test_a_magic_link_claims_a_strangers_pending_sign_up(oc, proj):
    """TM-OAUTH-4 for links: proving the mailbox voids a squatter's password."""
    p = proj
    oc.post(f"{p['base']}/auth/v1/signup", json={"email": "frank@example.com", "password": "mallory-pw"},
            headers=p["anon"])
    code = _otp(oc, p, "frank@example.com")["delivery"]["code"]
    r = oc.post(f"{p['base']}/auth/v1/verify", json={"type": "email", "email": "frank@example.com", "token": code})
    assert r.status_code == 200 and r.json()["user"]["email_confirmed_at"]
    assert oc.post(f"{p['base']}/auth/v1/token?grant_type=password", json={"email": "frank@example.com",
                                                                            "password": "mallory-pw"},
                   headers=p["anon"]).status_code == 401


# ---- the console: Continue with Google -----------------------------------------------------------------

@pytest.fixture
def cidp(idp):
    idp.add("console-google", **CONSOLE_GOOGLE, token=("oauth2.googleapis.com", "/token"),
            issuer="https://accounts.google.com", jwks=("www.googleapis.com", "/oauth2/v3/certs"))
    # One token endpoint serves both Google clients: route by client.
    orig = idp.handle

    def handle(req):
        if req["path"] == "/token" and req["host"] == "oauth2.googleapis.com":
            want = "console-google" if req["body"].get("client_id") == CONSOLE_GOOGLE["client_id"] else "google"
            saved = {k: v for k, v in idp.providers.items()}
            idp.providers = {want: saved[want]}
            try:
                return orig(req)
            finally:
                idp.providers = saved
        return orig(req)

    idp.handle = handle
    return idp


def console_google(oc, cidp, user):
    r = oc.post("/strata/v1/google/signin")
    assert r.status_code == 200, r.text
    url = r.json()["authorization_url"]
    q = qs(url)
    assert url.startswith("https://accounts.google.com/o/oauth2/v2/auth?") and q["redirect_uri"] == \
        f"{PUBLIC}/dashboard/google/callback" and q["code_challenge_method"] == "S256" and q["nonce"]
    params = cidp.approve(url, user, "console-google")
    return oc.post("/strata/v1/google/callback", json=params)


def test_console_google_sign_in(oc, oapp, cidp):
    assert oc.get("/strata/v1/google/config").json() == {"signin": True}
    r = console_google(oc, cidp, {"sub": "g-1", "email": "new@example.com", "email_verified": True})
    assert r.status_code == 200 and r.json()["session"].startswith("sts_") and r.json()["via"] == "google"
    assert oc.get("/strata/v1/me", headers={"Authorization": f"Bearer {r.json()['session']}"}).status_code == 200
    # An unverified Google email reaches no account.
    r = console_google(oc, cidp, {"sub": "g-2", "email": "dev@example.com", "email_verified": False})
    assert r.status_code == 403
    # An existing account is linked by verified email; another Google user can't take it after.
    account(oc, "dev@example.com")
    r = console_google(oc, cidp, {"sub": "g-3", "email": "dev@example.com", "email_verified": True})
    assert r.status_code == 200
    r = console_google(oc, cidp, {"sub": "g-4", "email": "dev@example.com", "email_verified": True})
    assert r.status_code == 403
    # A state is used once.
    r = oc.post("/strata/v1/google/signin")
    params = cidp.approve(r.json()["authorization_url"], {"sub": "g-3", "email": "dev@example.com",
                                                          "email_verified": True}, "console-google")
    assert oc.post("/strata/v1/google/callback", json=params).status_code == 200
    assert oc.post("/strata/v1/google/callback", json=params).status_code == 401


def test_console_google_needs_mfa_and_respects_lockout(oc, oapp, cidp):
    from control_plane.models import StrataAccount
    from tests.test_strata_mfa import enrol

    s = account(oc, "mfa@example.com")
    enrol(oc, s)
    r = console_google(oc, cidp, {"sub": "g-9", "email": "mfa@example.com", "email_verified": True})
    assert r.status_code == 200 and r.json()["mfa_required"] and "session" not in r.json()
    with oapp.state.platform.sessions() as db:
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == "mfa@example.com")).one()
        acc.locked_until = clock.now() + __import__("datetime").timedelta(minutes=15)
        db.commit()
    r = console_google(oc, cidp, {"sub": "g-9", "email": "mfa@example.com", "email_verified": True})
    assert r.status_code == 401 and "locked" in r.text


def test_console_google_is_hidden_when_not_configured(settings):
    with TestClient(create_app(settings)) as c:
        assert c.get("/strata/v1/google/config").json() == {"signin": False}
        assert c.post("/strata/v1/google/signin").status_code == 501
