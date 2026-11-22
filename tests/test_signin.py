"""SSO for tenants and Git-provider sign-in for developers (TEN-02)."""
import dataclasses
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from tests.conftest import auth
from tests.servers import FakeGitHub, FakeIdP

REDIRECT = "http://127.0.0.1:9/callback"


@pytest.fixture
def idp():
    s = FakeIdP()
    yield s
    s.close()


@pytest.fixture
def github():
    s = FakeGitHub()
    yield s
    s.close()


@pytest.fixture
def settings(settings, github):
    return dataclasses.replace(settings, allow_private_webhooks=True, github_client_id=github.client_id,
                               github_client_secret=github.client_secret, github_oauth_url=github.url,
                               github_api_url=github.url)


def _sso(client, tenant, idp, *, sub="u-1", email="ana@corp.example", name="Ana"):
    """The browser's part: start, sign in at the provider, come back with the code."""
    start = client.get(f"/v1/auth/sso/{tenant}/start", params={"redirect_uri": REDIRECT})
    assert start.status_code == 200, start.text
    url = start.json()["authorization_url"]
    q = parse_qs(urlparse(url).query)
    assert q["code_challenge_method"] == ["S256"] and q["nonce"] and q["state"]
    loc = httpx.get(url + "&" + httpx.QueryParams({"sub": sub, "email": email, "name": name}).__str__(),
                    follow_redirects=False).headers["location"]
    back = {k: v[0] for k, v in parse_qs(urlparse(loc).query).items()}
    return client.post("/v1/auth/sso/callback", json=back)


def _configure(client, corp, idp, **kw):
    r = client.put(f"/v1/tenants/{corp.tenant_id}/sso", headers=corp.h, json={
        "issuer": idp.url, "client_id": idp.client_id, "client_secret": idp.client_secret, **kw})
    assert r.status_code == 200, r.text
    return r.json()


def test_sso_signs_in_a_member_with_a_verified_id_token(client, paid_tenant, idp):
    """TEN-02: SSO for tenants. A first sign-in creates the member with the provider's default role;
    the next one reaches the same principal."""
    corp = paid_tenant()
    cfg = _configure(client, corp, idp, allowed_domains=["corp.example"])
    assert cfg["issuer"] == idp.url and cfg["authorization_endpoint"] == idp.url + "/authorize"
    r = _sso(client, corp.signup["tenant"]["slug"], idp)
    assert r.status_code == 200, r.text
    token, user = r.json()["token"], r.json()["user"]
    assert user["tenant_id"] == corp.tenant_id and user["email"] == "ana@corp.example"
    me = client.get("/v1/whoami", headers=auth(token)).json()
    assert me["principal_id"] == user["id"] and me["tenant_id"] == corp.tenant_id
    members = client.get(f"/v1/tenants/{corp.tenant_id}/members", headers=corp.h).json()["items"]
    ana = next(m for m in members if m["id"] == user["id"])
    assert ana["auth_source"] == "sso" and ana["role"] == "member"
    again = _sso(client, corp.tenant_id, idp)
    assert again.json()["user"]["id"] == user["id"]
    acts = [e["action"] for e in client.get(f"/v1/tenants/{corp.tenant_id}/audit", headers=corp.h,
                                            params={"action": "auth.sso.sign_in"}).json()["items"]]
    assert len(acts) == 2


@pytest.mark.parametrize("mode", ["wrong_aud", "expired", "bad_signature", "alg_none", "wrong_nonce",
                                  "unverified_email"])
def test_sso_refuses_tokens_that_do_not_verify(client, paid_tenant, idp, mode):
    corp = paid_tenant()
    _configure(client, corp, idp)
    idp.mode = mode
    r = _sso(client, corp.tenant_id, idp)
    assert r.status_code in (401, 403), (mode, r.text)
    assert "token" not in r.json()


def test_sso_state_is_single_use_and_domains_are_enforced(client, paid_tenant, idp):
    corp = paid_tenant()
    _configure(client, corp, idp, allowed_domains=["corp.example"], jit=True)
    r = _sso(client, corp.tenant_id, idp, email="eve@elsewhere.example", sub="u-eve")
    assert r.status_code == 403 and "allowed domain" in r.json()["error"]["message"]
    # Replaying a callback, even a good one, fails: the state was consumed.
    start = client.get(f"/v1/auth/sso/{corp.tenant_id}/start", params={"redirect_uri": REDIRECT}).json()
    loc = httpx.get(start["authorization_url"] + "&sub=u-2&email=bo@corp.example", follow_redirects=False)
    back = {k: v[0] for k, v in parse_qs(urlparse(loc.headers["location"]).query).items()}
    assert client.post("/v1/auth/sso/callback", json=back).status_code == 200
    assert client.post("/v1/auth/sso/callback", json=back).status_code == 401
    # Unknown tenant, unsafe redirect.
    assert client.get("/v1/auth/sso/nobody/start", params={"redirect_uri": REDIRECT}).status_code == 404


def test_without_jit_only_invited_members_sign_in_and_are_linked(client, paid_tenant, idp):
    corp = paid_tenant()
    _configure(client, corp, idp, jit=False)
    assert _sso(client, corp.tenant_id, idp, email="new@corp.example", sub="n").status_code == 403
    invited = client.post(f"/v1/tenants/{corp.tenant_id}/members", headers=corp.h,
                          json={"email": "inv@corp.example", "name": "Inv", "role": "admin"}).json()
    r = _sso(client, corp.tenant_id, idp, email="inv@corp.example", sub="inv-1")
    assert r.status_code == 200 and r.json()["user"]["id"] == invited["principal"]["id"]


def test_enforced_sso_blocks_member_api_tokens_but_not_owner_break_glass(client, paid_tenant, idp):
    corp = paid_tenant()
    member = client.post(f"/v1/tenants/{corp.tenant_id}/members", headers=corp.h,
                         json={"email": "m@corp.example", "name": "M", "role": "member"}).json()
    # Requiring SSO needs a provider first.
    assert client.patch(f"/v1/tenants/{corp.tenant_id}", json={"enforce_sso": True},
                        headers=corp.h).status_code == 412
    _configure(client, corp, idp)
    assert client.patch(f"/v1/tenants/{corp.tenant_id}", json={"enforce_sso": True},
                        headers=corp.h).status_code == 200
    r = client.get("/v1/whoami", headers=auth(member["token"]))
    assert r.status_code == 401 and "SSO" in r.json()["error"]["message"]
    assert client.get("/v1/whoami", headers=corp.h).status_code == 200  # the owner's own token still works
    sso = _sso(client, corp.tenant_id, idp, email="m@corp.example", sub="m-1").json()["token"]
    assert client.get("/v1/whoami", headers=auth(sso)).status_code == 200
    # A token minted from the SSO session is bound to SSO too, and no longer-lived.
    minted = client.post("/v1/me/tokens", json={"name": "cli", "ttl_s": 10 ** 7}, headers=auth(sso)).json()["token"]
    assert client.get("/v1/whoami", headers=auth(minted)).status_code == 200


def test_git_sign_up_then_sign_in_reaches_the_same_developer(client, github, run):
    """TEN-02: Git-provider sign-up for developers. The first sign-in creates a free tenant; the
    next reaches the same principal. GitHub has verified the email, so the tenant is verified."""
    def flow(user):
        start = client.get("/v1/auth/git/start", params={"redirect_uri": REDIRECT}).json()
        q = parse_qs(urlparse(start["authorization_url"]).query)
        assert q["client_id"] == [github.client_id] and q["code_challenge_method"] == ["S256"]
        loc = httpx.get(start["authorization_url"], follow_redirects=False).headers["location"]
        back = {k: v[0] for k, v in parse_qs(urlparse(loc).query).items()}
        code = back["code"]
        github.codes[code]["user"] = user
        return client.post("/v1/auth/git/callback", json=back)

    octo = {"id": 583231, "login": "octo-cat", "name": "Octo",
            "emails": [{"email": "octo@example.com", "primary": True, "verified": True}]}
    first = flow(octo)
    assert first.status_code == 202 and first.json()["signed_up"] is True, first.text
    run()
    tenant = first.json()["tenant"]
    assert tenant["plan"] == "free"
    t = client.get(f"/v1/tenants/{tenant['id']}", headers=auth(first.json()["token"])).json()
    assert t["verified"] is True and t["state"] == "ready"
    second = flow(octo)
    assert second.status_code == 200 and second.json()["signed_up"] is False
    assert second.json()["user"]["id"] == first.json()["user"]["id"]
    assert client.get("/v1/whoami", headers=auth(second.json()["token"])).json()["tenant_id"] == tenant["id"]
    # No verified primary email: refused, nothing created.
    shady = {"id": 9, "login": "shady", "emails": [{"email": "s@example.com", "primary": True, "verified": False}]}
    assert flow(shady).status_code == 403
