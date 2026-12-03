"""A Strata project as an OAuth 2.1 authorization server (strata/oauth_server), MCP authorization, and
CORS for the project API. Each TM-OAUTHSRV-* row in docs/threat-model.md names its regression test
here.

The client is a fake: plain HTTP calls with the cookies a browser would keep (the test client is on
the server's https origin, so Secure cookies are sent). One check renders the consent screen in
Chromium (playwright for node), desktop and phone, light and dark. The project-database tests need
a real Postgres (CP_TEST_MERCURY_URL)."""
import base64
import hashlib
import json
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from control_plane.strata import mfa
from tests.test_strata import needs_pg
from tests.test_strata_oauth import (GOOGLE, PUBLIC, _drop_databases, dns, google_on, idp, new_project,  # noqa: F401
                                     oapp)

APP = "https://app.example.com"
CB = "https://app.example.com/callback"
ROOT = Path(__file__).resolve().parent.parent
pytestmark = needs_pg


@pytest.fixture
def sc(oapp):
    with TestClient(oapp, base_url=PUBLIC) as c:
        yield c
        _drop_databases(oapp)


def make_project(sc, oapp, *, plan="free", email="dev@example.com", name="shop"):
    pid, h, s = new_project(sc, oapp, email=email, plan=plan, name=name)
    r = sc.patch(f"/strata/v1/projects/{pid}/auth/settings", json={"confirm_email": False, "site_url": APP,
                                                                   "redirect_urls": ["http://localhost:3000"]}, headers=h)
    assert r.status_code == 200, r.text
    api = sc.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    return {"pid": pid, "h": h, "base": f"/p/{pid}", "anon": {"apikey": api["anon_key"]},
            "service": {"apikey": api["service_role_key"]}, "service_key": api["service_role_key"],
            "anon_key": api["anon_key"]}


@pytest.fixture
def p(sc, oapp):
    return make_project(sc, oapp)


def enable(sc, p, **kw):
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/oauth", json={"enabled": True, **kw}, headers=p["h"])
    assert r.status_code == 200, r.text
    return r.json()


def new_client(sc, p, expect=201, **kw):
    body = {"name": "Acme Reader", "redirect_uris": [CB], "client_type": "confidential",
            "logo_url": "https://app.example.com/logo.png",
            "scopes": ["openid", "email", "profile", "offline_access", "mcp"], **kw}
    r = sc.post(f"/strata/v1/projects/{p['pid']}/oauth/clients", json=body, headers=p["h"])
    assert r.status_code == expect, r.text
    return r.json()


def sql(sc, p, q):
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": q}, headers=p["service"])
    assert r.status_code == 200, r.text
    return r.json().get("rows")


def add_user(sc, p, email="alice@example.com", password="alice-password"):
    r = sc.post(f"{p['base']}/auth/v1/admin/users", json={"email": email, "password": password}, headers=p["service"])
    assert r.status_code == 201, r.text
    return {**r.json(), "password": password}


def s256(v: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


def qs(url: str) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def claims(jwt: str) -> dict:
    b = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)))


def form_t(html: str) -> str:
    return re.search(r'name=t value="([^"]+)"', html).group(1)


def auth_params(client, verifier, *, scope="openid email profile offline_access", state="st-123", **extra):
    q = {"response_type": "code", "client_id": client["client_id"], "redirect_uri": CB, "state": state,
         "code_challenge": s256(verifier), "code_challenge_method": "S256", "scope": scope}
    q.update({k: v for k, v in extra.items() if v is not None})
    return q


def authorize(sc, p, client, *, user=None, scope="openid email profile offline_access", decision="allow",
              verifier=None, browser=None, **extra):
    """Browser side: /authorize → (hosted sign-in) → (consent) → back at the app. (params, verifier)."""
    b = browser or sc
    verifier = verifier or secrets.token_urlsafe(48)
    r = b.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(client, verifier, scope=scope, **extra),
              follow_redirects=False)
    assert r.status_code in (302, 303), r.text
    loc = r.headers["location"]
    if "/oauth/signin" in loc:
        page = b.get(loc)
        assert page.status_code == 200, page.text
        r = b.post(f"{p['base']}/auth/v1/oauth/signin", data={"authorization_id": qs(loc)["authorization_id"],
                                                               "t": form_t(page.text), "email": user["email"],
                                                               "password": user["password"]}, follow_redirects=False)
        assert r.status_code == 303, r.text
        loc = r.headers["location"]
    if "/oauth/consent" in loc:
        page = b.get(loc)
        assert page.status_code == 200, page.text
        r = b.post(f"{p['base']}/auth/v1/oauth/consent", data={"authorization_id": qs(loc)["authorization_id"],
                                                                "t": form_t(page.text), "decision": decision},
                   follow_redirects=False)
        assert r.status_code == 303, r.text
        loc = r.headers["location"]
    assert loc.startswith(CB), loc
    return qs(loc), verifier


def token(sc, p, client, form, *, basic=True):
    if client.get("client_secret") and basic:
        return sc.post(f"{p['base']}/auth/v1/oauth/token", data=form, auth=(client["client_id"], client["client_secret"]))
    data = {**form, "client_id": client["client_id"]}
    if client.get("client_secret"):
        data["client_secret"] = client["client_secret"]
    return sc.post(f"{p['base']}/auth/v1/oauth/token", data=data)


def exchange(sc, p, client, code, verifier, **extra):
    return token(sc, p, client, {"grant_type": "authorization_code", "code": code, "code_verifier": verifier,
                                 "redirect_uri": CB, **extra})


def sign_in_app(sc, p, client, user, **kw):
    back, v = authorize(sc, p, client, user=user, **kw)
    r = exchange(sc, p, client, back["code"], v, **({"resource": kw["resource"]} if kw.get("resource") else {}))
    assert r.status_code == 200, r.text
    return r.json()


def bearer(t):
    return {"Authorization": f"Bearer {t}"}


NOTES_SQL = """
create table public.notes (id serial primary key, user_id uuid not null default auth.uid(), body text);
alter table public.notes enable row level security;
create policy "read own" on public.notes for select using (user_id = auth.uid());
create policy "apps need notes:write" on public.notes for insert
  with check (user_id = auth.uid() and (auth.client_id() is null or auth.has_scope('notes:write')));
create table public.reports (id int primary key, title text);
alter table public.reports enable row level security;
create policy "apps with reports:read" on public.reports for select using (auth.has_scope('reports:read'));
insert into public.reports values (1, 'Quarterly');
"""


# ---- discovery and keys ----------------------------------------------------------------------------

def test_metadata_discovery_and_jwks(sc, p):
    """RFC 8414 / OIDC discovery at every place a client looks; S256 only, code only, no implicit or
    password grant; the JWKS has the project's ES256 key once it signs (TM-OAUTHSRV-1, -3)."""
    assert sc.get(f"{p['base']}/.well-known/oauth-authorization-server").status_code == 404  # off by default
    enable(sc, p)
    iss = f"{PUBLIC}/p/{p['pid']}/auth/v1"
    for path in (f"/p/{p['pid']}/.well-known/oauth-authorization-server", f"/p/{p['pid']}/.well-known/openid-configuration",
                 f"/.well-known/oauth-authorization-server/p/{p['pid']}/auth/v1",
                 f"/.well-known/openid-configuration/p/{p['pid']}/auth/v1",
                 f"/p/{p['pid']}/auth/v1/.well-known/openid-configuration"):
        r = sc.get(path)
        assert r.status_code == 200, (path, r.text)
        m = r.json()
        assert m["issuer"] == iss and m["authorization_endpoint"] == iss + "/oauth/authorize"
        assert m["jwks_uri"] == iss + "/oauth/jwks" and m["token_endpoint"] == iss + "/oauth/token"
    assert m["code_challenge_methods_supported"] == ["S256"] and m["response_types_supported"] == ["code"]
    assert "password" not in m["grant_types_supported"] and "implicit" not in m["grant_types_supported"]
    assert m["authorization_response_iss_parameter_supported"] is True
    assert {"openid", "email", "profile", "offline_access", "mcp"} <= set(m["scopes_supported"])
    assert "registration_endpoint" not in m
    assert sc.get(f"{p['base']}/auth/v1/oauth/jwks").json() == {"keys": []}
    c = new_client(sc, p)
    u = add_user(sc, p)
    t = sign_in_app(sc, p, c, u)
    ks = sc.get(f"{p['base']}/auth/v1/oauth/jwks").json()["keys"]
    assert len(ks) == 1 and ks[0]["kty"] == "EC" and ks[0]["crv"] == "P-256" and ks[0]["alg"] == "ES256"
    assert "d" not in ks[0]  # never the private half
    head = json.loads(base64.urlsafe_b64decode(t["access_token"].split(".")[0] + "=="))
    assert head == {"alg": "ES256", "kid": ks[0]["kid"], "typ": "at+jwt"}
    # The project's own HS256 sessions are unchanged.
    s = sc.post(f"{p['base']}/auth/v1/token?grant_type=password", json={"email": u["email"], "password": u["password"]},
                headers=p["anon"]).json()
    assert json.loads(base64.urlsafe_b64decode(s["access_token"].split(".")[0] + "=="))["alg"] == "HS256"


# ---- the code flow -------------------------------------------------------------------------------

def test_code_flow_with_pkce_tokens_work_with_rls_like_a_user_session(sc, p):
    """TM-OAUTHSRV-1 (code interception): the code is single use, 60 s, bound to the client, the
    redirect URI and the verifier; a replayed code revokes what it was exchanged for."""
    enable(sc, p, custom_scopes=[{"name": "notes:write", "description": "Add notes"}])
    c = new_client(sc, p, scopes=["openid", "email", "profile", "offline_access", "notes:write"])
    alice, bob = add_user(sc, p), add_user(sc, p, "bob@example.com", "bob-password")
    sql(sc, p, NOTES_SQL)
    sql(sc, p, f"insert into public.notes (user_id, body) values ('{alice['id']}', 'alice note'), "
               f"('{bob['id']}', 'bob note')")
    back, v = authorize(sc, p, c, user=alice, nonce="n-1")
    assert back["state"] == "st-123" and back["iss"] == f"{PUBLIC}/p/{p['pid']}/auth/v1"
    # A wrong verifier spends the code; so does another client.
    assert exchange(sc, p, c, back["code"], secrets.token_urlsafe(48)).json()["error"] == "invalid_grant"
    assert exchange(sc, p, c, back["code"], v).json()["error"] == "invalid_grant"
    back, v = authorize(sc, p, c, user=alice, nonce="n-2")  # remembered consent: straight back
    other = new_client(sc, p, name="Other", redirect_uris=[CB])
    assert exchange(sc, p, other, back["code"], v).json()["error"] == "invalid_grant"
    back, v = authorize(sc, p, c, user=alice, nonce="n-3")
    assert exchange(sc, p, c, back["code"], v, redirect_uri=CB + "/x").json()["error"] == "invalid_grant"
    back, v = authorize(sc, p, c, user=alice, nonce="n-4")
    assert token(sc, p, c, {"grant_type": "authorization_code", "code": back["code"]}).json()["error"] == "invalid_request"
    back, v = authorize(sc, p, c, user=alice, nonce="n-5")
    r = exchange(sc, p, c, back["code"], v)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store", r.text
    t = r.json()
    assert t["token_type"] == "Bearer" and t["expires_in"] == 3600 and t["refresh_token"].startswith("ort_")
    at = claims(t["access_token"])
    assert at["sub"] == alice["id"] and at["role"] == "authenticated" and at["client_id"] == c["client_id"]
    assert at["aud"] == f"{PUBLIC}/p/{p['pid']}" and at["iss"] == f"{PUBLIC}/p/{p['pid']}/auth/v1"
    assert at["scope"] == "openid email profile offline_access" and at["email"] == alice["email"]
    assert at["aal"] == "aal1" and at["amr"][0]["method"] == "password" and at["exp"] - at["iat"] == 3600
    idt = claims(t["id_token"])
    assert idt["aud"] == c["client_id"] and idt["nonce"] == "n-5" and idt["email"] == alice["email"]
    # Replay of a used code: refused, and the tokens it gave are revoked (RFC 6749 §4.1.2).
    rows = sc.get(f"{p['base']}/rest/v1/notes", headers={**p["anon"], **bearer(t["access_token"])})
    assert rows.status_code == 200 and [x["body"] for x in rows.json()] == ["alice note"]  # RLS: alice's only
    assert sc.get(f"{p['base']}/rest/v1/notes", headers=bearer(t["access_token"])).status_code == 200  # no apikey needed
    assert exchange(sc, p, c, back["code"], v).json()["error"] == "invalid_grant"
    assert sc.get(f"{p['base']}/rest/v1/notes", headers=bearer(t["access_token"])).status_code == 401
    # 60 seconds.
    back, v = authorize(sc, p, c, user=alice)
    sql(sc, p, "update auth.oauth_authorizations set code_expires_at = now() - interval '1 second' "
               "where code_used_at is null and code_hash is not null")
    assert exchange(sc, p, c, back["code"], v).json()["error"] == "invalid_grant"
    # Codes and refresh tokens are kept as SHA-256 only.
    back, v = authorize(sc, p, c, user=alice)
    stored = sql(sc, p, "select code_hash from auth.oauth_authorizations where code_hash is not null")
    assert all(back["code"] not in json.dumps(r) for r in stored)
    assert any(hashlib.sha256(back["code"].encode()).hexdigest() in json.dumps(r) for r in stored)


def test_rls_scopes_and_client_id_in_policies(sc, p):
    """Policies can check the token's scopes (auth.has_scope, auth.jwt()->>'scope') and its app
    (auth.client_id()); the helpers are hardened like auth.uid(); a user's own session still works."""
    enable(sc, p, custom_scopes=[{"name": "notes:write", "description": "Add notes"}])
    reader = new_client(sc, p, name="Reader", scopes=["openid", "email"])
    writer = new_client(sc, p, name="Writer", scopes=["openid", "notes:write"])
    alice = add_user(sc, p)
    sql(sc, p, NOTES_SQL)
    t_read = sign_in_app(sc, p, reader, alice, scope="openid email")
    t_write = sign_in_app(sc, p, writer, alice, scope="openid notes:write")
    h = {"Content-Type": "application/json", "Prefer": "return=representation"}
    r = sc.post(f"{p['base']}/rest/v1/notes", json={"body": "from reader"}, headers={**h, **bearer(t_read["access_token"])})
    assert r.status_code == 403, r.text  # no notes:write
    r = sc.post(f"{p['base']}/rest/v1/notes", json={"body": "from writer"}, headers={**h, **bearer(t_write["access_token"])})
    assert r.status_code == 201, r.text
    s = sc.post(f"{p['base']}/auth/v1/token?grant_type=password", json={"email": alice["email"], "password": alice["password"]},
                headers=p["anon"]).json()
    r = sc.post(f"{p['base']}/rest/v1/notes", json={"body": "own session"}, headers={**h, **p["anon"], **bearer(s["access_token"])})
    assert r.status_code == 201, r.text  # auth.client_id() is null for the user's own session
    sql(sc, p, "create function public.whoami() returns json language sql stable as $$ select json_build_object("
               "'uid', auth.uid(), 'client', auth.client_id(), 'scope', auth.jwt()->>'scope', 'w', "
               "auth.has_scope('notes:write'), 'aal', auth.aal()) $$")
    r = sc.post(f"{p['base']}/rest/v1/rpc/whoami", json={}, headers=bearer(t_write["access_token"]))
    assert r.status_code == 200 and r.json() == {"uid": alice["id"], "client": writer["client_id"],
                                                 "scope": "openid notes:write", "w": True, "aal": "aal1"}, r.text
    r = sc.post(f"{p['base']}/rest/v1/rpc/whoami", json={}, headers={**p["anon"], **bearer(s["access_token"])})
    assert r.json()["client"] is None and r.json()["w"] is False
    fns = sql(sc, p, "select p.proname, p.prosecdef, p.proconfig from pg_proc p join pg_namespace n on n.oid = "
                     "p.pronamespace where n.nspname = 'auth' and p.proname in ('client_id', 'has_scope') order by 1")
    assert [(f[0], f[1]) for f in fns] == [("client_id", False), ("has_scope", False)]
    assert all("search_path=pg_catalog, pg_temp" in (f[2] or [""])[0] for f in fns)


def test_redirect_uri_is_exact_and_authorize_is_never_an_open_redirect(sc, p):
    """TM-OAUTHSRV-3 (redirect URI manipulation) and TM-OAUTHSRV-4 (open redirect): an unknown client
    or an unregistered redirect URI gets a page, never a redirect; other errors go back to the
    registered URI with state and iss."""
    enable(sc, p)
    c = new_client(sc, p, redirect_uris=[CB, "https://app.example.com/other"])
    v = secrets.token_urlsafe(48)
    url = f"{p['base']}/auth/v1/oauth/authorize"
    for bad in (CB + "/", CB + "?x=1", "https://app.example.com.evil.test/callback", "https://evil.test/callback",
                CB.upper(), "http://app.example.com/callback", CB + "#frag"):
        r = sc.get(url, params=auth_params(c, v, redirect_uri=bad), follow_redirects=False)
        assert r.status_code == 400 and "location" not in r.headers, bad
    r = sc.get(url, params={**auth_params(c, v), "client_id": "oc_unknown"}, follow_redirects=False)
    assert r.status_code == 400 and "location" not in r.headers
    q = auth_params(c, v)
    q.pop("redirect_uri")  # two registered: it must be named
    assert sc.get(url, params=q, follow_redirects=False).status_code == 400
    iss = f"{PUBLIC}/p/{p['pid']}/auth/v1"

    def err(**over):
        q = {**auth_params(c, v), **over}
        q = {k: x for k, x in q.items() if x is not None}
        r = sc.get(url, params=q, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith(CB + "?"), r.text
        return qs(r.headers["location"])

    assert err(response_type="token")["error"] == "unsupported_response_type"
    e = err(state=None)
    assert e["error"] == "invalid_request" and "state" in e["error_description"] and e["iss"] == iss
    assert err(code_challenge=None)["error"] == "invalid_request"
    assert err(code_challenge_method="plain")["error"] == "invalid_request"
    assert err(code_challenge_method=None)["error"] == "invalid_request"
    e = err(scope="openid admin")
    assert e["error"] == "invalid_scope" and e["state"] == "st-123" and e["iss"] == iss
    assert err(resource="https://evil.test/api")["error"] == "invalid_target"
    assert err(resource=f"{PUBLIC}/p/prj_other")["error"] == "invalid_target"
    assert err(prompt="none")["error"] == "login_required"
    # Console registration refuses dangerous redirect URIs; a reverse-domain scheme is fine.
    for bad in ("javascript:alert(1)", "http://example.com/cb", "https://app.example.com/cb#x", "data:text/html,x",
                "myapp:/cb", "https://user:pw@app.example.com/cb"):
        new_client(sc, p, expect=422, redirect_uris=[bad])
    new_client(sc, p, name="Native", client_type="public", redirect_uris=["com.example.app:/oauth", "http://127.0.0.1:8123/cb"])
    new_client(sc, p, expect=422, logo_url="http://app.example.com/logo.png")


def test_consent_needs_the_browser_that_started_it_and_a_form_token(sc, p, oapp):
    """TM-OAUTHSRV-6 (CSRF on consent): the sign-in and consent pages refuse a browser without the
    request's binding cookie, and every form needs its token."""
    enable(sc, p)
    c = new_client(sc, p)
    alice = add_user(sc, p)
    v = secrets.token_urlsafe(48)
    r = sc.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v), follow_redirects=False)
    signin = r.headers["location"]
    aid = qs(signin)["authorization_id"]
    if True:  # someone else's browser, sent the link
        victim = TestClient(oapp, base_url=PUBLIC)
        assert victim.get(signin).status_code == 403
        assert victim.post(f"{p['base']}/auth/v1/oauth/signin", data={"authorization_id": aid, "t": "x",
                                                                       "email": alice["email"], "password": alice["password"]},
                           follow_redirects=False).status_code == 403
    page = sc.get(signin)
    assert sc.post(f"{p['base']}/auth/v1/oauth/signin", data={"authorization_id": aid, "t": "0" * 64, "email": alice["email"],
                                                               "password": alice["password"]},
                   follow_redirects=False).status_code == 403
    r = sc.post(f"{p['base']}/auth/v1/oauth/signin", data={"authorization_id": aid, "t": form_t(page.text),
                                                            "email": alice["email"], "password": "wrong"})
    assert r.status_code == 401 and "invalid email or password" in r.text
    r = sc.post(f"{p['base']}/auth/v1/oauth/signin", data={"authorization_id": aid, "t": form_t(page.text),
                                                            "email": alice["email"], "password": alice["password"]},
                follow_redirects=False)
    consent = r.headers["location"]
    assert "/oauth/consent" in consent
    page = sc.get(consent)
    # A form token from another request doesn't work for this one.
    r2 = sc.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v, state="other"), follow_redirects=False)
    other_page = sc.get(r2.headers["location"])
    other_t = form_t(other_page.text)
    assert other_t != form_t(page.text)
    assert sc.post(f"{p['base']}/auth/v1/oauth/consent", data={"authorization_id": aid, "t": other_t, "decision": "allow"},
                   follow_redirects=False).status_code == 403
    r = sc.post(f"{p['base']}/auth/v1/oauth/consent", data={"authorization_id": aid, "t": form_t(page.text),
                                                             "decision": "deny"}, follow_redirects=False)
    back = qs(r.headers["location"])
    assert back["error"] == "access_denied" and back["state"] == "st-123"
    # Used: the same request can't be approved afterwards.
    assert sc.post(f"{p['base']}/auth/v1/oauth/consent", data={"authorization_id": aid, "t": form_t(page.text),
                                                                "decision": "allow"}, follow_redirects=False).status_code == 400


def test_consent_screen_shows_who_and_what_and_cannot_be_framed(sc, p, tmp_path):
    """TM-OAUTHSRV-7 (consent phishing) and TM-OAUTHSRV-8 (clickjacking)."""
    enable(sc, p, dynamic_registration=True)
    c = new_client(sc, p, name="Acme <Reader>")
    alice = add_user(sc, p)
    v = secrets.token_urlsafe(48)
    r = sc.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v), follow_redirects=False)
    page = sc.get(r.headers["location"])
    for resp in (page,):
        assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]
        assert resp.headers["x-frame-options"] == "DENY" and resp.headers["cache-control"] == "no-store"
        assert "script-src" not in resp.headers["content-security-policy"]  # default-src 'none': no scripts
    r = sc.post(f"{p['base']}/auth/v1/oauth/signin", data={"authorization_id": qs(r.headers["location"])["authorization_id"],
                                                            "t": form_t(page.text), "email": alice["email"],
                                                            "password": alice["password"]}, follow_redirects=False)
    consent = sc.get(r.headers["location"])
    html = consent.text
    assert "Acme &lt;Reader&gt;" in html and "<Reader>" not in html  # escaped
    assert "Verified" in html and 'src="https://app.example.com/logo.png"' in html
    assert alice["email"] in html and "app.example.com" in html and "See your email address" in html
    assert "frame-ancestors 'none'" in consent.headers["content-security-policy"]
    assert "form-action 'self' https://app.example.com" in consent.headers["content-security-policy"]
    # A self-registered app: flagged, no logo.
    d = sc.post(f"{p['base']}/auth/v1/oauth/register", json={"client_name": "Totally Legit", "redirect_uris": [CB],
                                                              "logo_uri": "https://evil.test/logo.png"}).json()
    r = sc.get(f"{p['base']}/auth/v1/oauth/authorize", params={**auth_params({"client_id": d["client_id"]}, v),
                                                               "scope": "openid email"}, follow_redirects=False)
    assert "/oauth/consent" in r.headers["location"]  # the browser is still signed in to the hosted page
    html = sc.get(r.headers["location"]).text
    assert "Unverified" in html and "isn't verified" in html and "evil.test" not in html and "<img" not in html
    out = tmp_path / "oauth_consent.html"
    out.write_text(consent.text)
    _browser_check(out)


def _browser_check(html_file: Path):
    """The consent screen in Chromium: desktop and phone, light and dark; no horizontal scroll, both
    buttons on screen, dark mode really dark."""
    ok = shutil.which("node") and subprocess.run(["node", "-e", "require('playwright')"], capture_output=True).returncode == 0
    if not ok:
        pytest.skip("node and playwright are needed for the browser check")
    script = r"""
const { chromium } = require("playwright");
const fs = require("fs");
(async () => {
  const html = fs.readFileSync(process.argv[2], "utf8");
  const browser = await chromium.launch();
  const out = [];
  for (const [name, vp, mobile] of [["desktop", { width: 1280, height: 800 }, false], ["phone", { width: 390, height: 844 }, true]]) {
    for (const scheme of ["light", "dark"]) {
      const ctx = await browser.newContext({ viewport: vp, isMobile: mobile, hasTouch: mobile, colorScheme: scheme,
                                            javaScriptEnabled: false });
      const page = await ctx.newPage();
      await page.route("**/*", (r) => r.abort());  // the logo: no network in the test
      await page.setContent(html, { waitUntil: "domcontentloaded" });
      const m = await page.evaluate(() => {
        const b = [...document.querySelectorAll("button")].map((x) => x.getBoundingClientRect());
        return { scroll: document.documentElement.scrollWidth, width: window.innerWidth, buttons: b.length,
                 visible: b.every((r) => r.width > 40 && r.left >= 0 && r.right <= window.innerWidth),
                 bg: getComputedStyle(document.body).backgroundColor, text: document.body.innerText };
      });
      out.push({ name, scheme, ...m });
      await page.screenshot({ path: process.argv[3] + `/consent-${name}-${scheme}.png`, fullPage: true });
      await ctx.close();
    }
  }
  await browser.close();
  console.log(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
"""
    js = html_file.parent / "oauth_consent_check.js"
    js.write_text(script)
    r = subprocess.run(["node", str(js), str(html_file), str(html_file.parent)], capture_output=True, text=True,
                       timeout=120, cwd=ROOT)
    assert r.returncode == 0, r.stderr[-2000:]
    res = json.loads(r.stdout.strip().splitlines()[-1])
    assert len(res) == 4
    for x in res:
        assert x["scroll"] <= x["width"], x
        assert x["buttons"] == 2 and x["visible"], x
        assert "Allow" in x["text"] and "Deny" in x["text"] and "alice@example.com" in x["text"]
    light = next(x for x in res if x["scheme"] == "light")["bg"]
    dark = next(x for x in res if x["scheme"] == "dark")["bg"]
    lum = lambda c: sum(int(n) for n in re.findall(r"\d+", c)[:3])  # noqa: E731
    assert lum(light) > 600 and lum(dark) < 100, (light, dark)


# ---- remembered consent, grants, refresh -----------------------------------------------------------

def test_remembered_consent_and_revocation_by_the_user_and_the_owner(sc, p):
    enable(sc, p)
    c = new_client(sc, p)
    alice = add_user(sc, p)
    t = sign_in_app(sc, p, c, alice)
    # The same (or fewer) scopes again: no consent screen.
    v = secrets.token_urlsafe(48)
    r = sc.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v, scope="openid email"),
               follow_redirects=False)
    assert r.headers["location"].startswith(CB) and "code" in qs(r.headers["location"])
    # More scopes: asked again.
    r = sc.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v, scope="openid email mcp"),
               follow_redirects=False)
    assert "/oauth/consent" in r.headers["location"]
    # prompt=consent always asks.
    r = sc.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v, scope="openid", prompt="consent"),
               follow_redirects=False)
    assert "/oauth/consent" in r.headers["location"]
    # The user's own grants (their session; an app's token can't do this).
    s = sc.post(f"{p['base']}/auth/v1/token?grant_type=password", json={"email": alice["email"], "password": alice["password"]},
                headers=p["anon"]).json()
    me = {**p["anon"], **bearer(s["access_token"])}
    g = sc.get(f"{p['base']}/auth/v1/oauth/grants", headers=me)
    assert g.status_code == 200 and [x["client_id"] for x in g.json()["grants"]] == [c["client_id"]]
    assert g.json()["grants"][0]["client_name"] == "Acme Reader"
    assert sc.get(f"{p['base']}/auth/v1/oauth/grants", headers=bearer(t["access_token"])).status_code == 403
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t["access_token"])).status_code == 200
    assert sc.delete(f"{p['base']}/auth/v1/oauth/grants", params={"client_id": c["client_id"]}, headers=me).status_code == 204
    # Revoked at once: the access token, and the refresh token.
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t["access_token"])).status_code == 401
    assert token(sc, p, c, {"grant_type": "refresh_token", "refresh_token": t["refresh_token"]}).json()["error"] == "invalid_grant"
    r = sc.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v, scope="openid"), follow_redirects=False)
    assert "/oauth/consent" in r.headers["location"]
    # The project owner sees and revokes grants too.
    t2 = sign_in_app(sc, p, c, alice)
    g = sc.get(f"/strata/v1/projects/{p['pid']}/oauth/grants", headers=p["h"]).json()["grants"]
    assert [(x["email"], x["client_id"], x["live_sessions"]) for x in g] == [(alice["email"], c["client_id"], 1)]
    r = sc.delete(f"/strata/v1/projects/{p['pid']}/oauth/grants", params={"client_id": c["client_id"], "user_id": alice["id"]},
                  headers=p["h"])
    assert r.status_code == 200 and r.json()["revoked_sessions"] == 1
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t2["access_token"])).status_code == 401
    # Signing out everywhere ends the app's tokens too.
    t3 = sign_in_app(sc, p, c, alice)
    s = sc.post(f"{p['base']}/auth/v1/token?grant_type=password", json={"email": alice["email"], "password": alice["password"]},
                headers=p["anon"]).json()
    time.sleep(1.1)
    assert sc.post(f"{p['base']}/auth/v1/logout", headers={**p["anon"], **bearer(s["access_token"])}).status_code == 204
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t3["access_token"])).status_code == 401
    assert token(sc, p, c, {"grant_type": "refresh_token", "refresh_token": t3["refresh_token"]}).json()["error"] == "invalid_grant"


def test_refresh_rotation_and_reuse_revokes_the_grant(sc, p):
    """TM-OAUTHSRV-10 (refresh replay): each refresh token works once; a used one presented again
    ends the whole grant, the newest tokens included; another client can't use it."""
    enable(sc, p)
    c = new_client(sc, p)
    pub = new_client(sc, p, name="SPA", client_type="public")
    alice = add_user(sc, p)
    t = sign_in_app(sc, p, c, alice)
    r = token(sc, p, c, {"grant_type": "refresh_token", "refresh_token": t["refresh_token"]})
    assert r.status_code == 200, r.text
    t2 = r.json()
    assert t2["refresh_token"] != t["refresh_token"] and claims(t2["access_token"])["sid"] == claims(t["access_token"])["sid"]
    # Down-scoping is fine, adding a scope isn't.
    r = token(sc, p, c, {"grant_type": "refresh_token", "refresh_token": t2["refresh_token"], "scope": "openid email mcp"})
    assert r.json()["error"] == "invalid_scope"
    r = token(sc, p, c, {"grant_type": "refresh_token", "refresh_token": t2["refresh_token"]})
    assert r.json()["error"] == "invalid_grant"  # t2's refresh token was spent by the failed attempt above
    t = sign_in_app(sc, p, c, alice)
    t2 = token(sc, p, c, {"grant_type": "refresh_token", "refresh_token": t["refresh_token"], "scope": "openid"}).json()
    assert t2["scope"] == "openid"
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t2["access_token"])).status_code == 200
    # The old one again: the grant is revoked, the latest tokens with it.
    assert token(sc, p, c, {"grant_type": "refresh_token", "refresh_token": t["refresh_token"]}).json()["error"] == "invalid_grant"
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t2["access_token"])).status_code == 401
    assert token(sc, p, c, {"grant_type": "refresh_token", "refresh_token": t2["refresh_token"]}).json()["error"] == "invalid_grant"
    # Another client presenting it: refused (and the grant ends).
    t = sign_in_app(sc, p, c, alice)
    assert token(sc, p, pub, {"grant_type": "refresh_token", "refresh_token": t["refresh_token"]}).json()["error"] == "invalid_grant"
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t["access_token"])).status_code == 401
    # A public client: no secret, PKCE, refresh works for it.
    tp = sign_in_app(sc, p, pub, alice)
    assert "client_secret" not in pub
    r = token(sc, p, pub, {"grant_type": "refresh_token", "refresh_token": tp["refresh_token"]})
    assert r.status_code == 200, r.text
    rows = sql(sc, p, "select token_hash from auth.oauth_refresh_tokens")
    assert all(tp["refresh_token"] not in json.dumps(x) for x in rows)


def test_client_authentication_and_client_credentials(sc, p):
    """TM-OAUTHSRV-12 (client secrets: hashed, shown once, rotatable) and TM-OAUTHSRV-13 (scope
    escalation: client_credentials only for confidential clients and only the project's own scopes;
    a client token runs as anon, never service_role)."""
    enable(sc, p, custom_scopes=[{"name": "reports:read", "description": "Read reports"}])
    c = new_client(sc, p, scopes=["openid", "reports:read"])
    pub = new_client(sc, p, name="SPA", client_type="public", scopes=["openid", "reports:read"])
    assert c["client_secret"].startswith("ocs_") and c["secret_hint"] == "…" + c["client_secret"][-4:]
    listed = sc.get(f"/strata/v1/projects/{p['pid']}/oauth", headers=p["h"]).json()
    assert c["client_secret"] not in json.dumps(listed)
    sql(sc, p, NOTES_SQL)
    cc = {"grant_type": "client_credentials"}
    r = token(sc, p, c, cc)
    assert r.status_code == 200, r.text
    t = r.json()
    assert t["scope"] == "reports:read" and "refresh_token" not in t and "id_token" not in t
    at = claims(t["access_token"])
    assert at["role"] == "anon" and at["sub"] == c["client_id"] and at["client_id"] == c["client_id"]
    assert token(sc, p, c, cc, basic=False).status_code == 200  # client_secret_post
    rows = sc.get(f"{p['base']}/rest/v1/reports", headers=bearer(t["access_token"]))
    assert rows.status_code == 200 and rows.json() == [{"id": 1, "title": "Quarterly"}]
    assert sc.get(f"{p['base']}/rest/v1/reports", headers=p["anon"]).json() == []  # no scope: nothing
    assert sc.get(f"{p['base']}/rest/v1/notes", headers=bearer(t["access_token"])).json() == []  # no user
    assert sc.get(f"{p['base']}/auth/v1/admin/users", headers=bearer(t["access_token"])).status_code in (401, 403)
    assert token(sc, p, c, {**cc, "scope": "openid"}).json()["error"] == "invalid_scope"
    assert token(sc, p, pub, cc).json()["error"] == "unauthorized_client"
    assert token(sc, p, c, {"grant_type": "password", "username": "a", "password": "b"}).json()["error"] == "unsupported_grant_type"
    assert token(sc, p, c, {"grant_type": "implicit"}).json()["error"] == "unsupported_grant_type"
    bad = sc.post(f"{p['base']}/auth/v1/oauth/token", data=cc, auth=(c["client_id"], "ocs_wrong"))
    assert bad.status_code == 401 and bad.json()["error"] == "invalid_client" and "Basic" in bad.headers["www-authenticate"]
    assert sc.post(f"{p['base']}/auth/v1/oauth/token", data={**cc, "client_id": c["client_id"]}).status_code == 401
    assert sc.post(f"{p['base']}/auth/v1/oauth/token", data={**cc, "client_id": pub["client_id"], "client_secret": "x"}
                   ).status_code == 401
    # Rotation: the old secret stops working at once; only the SHA-256 is stored.
    r = sc.post(f"/strata/v1/projects/{p['pid']}/oauth/clients/{c['client_id']}/secret", headers=p["h"])
    new = r.json()["client_secret"]
    assert new != c["client_secret"] and token(sc, p, c, cc).status_code == 401
    assert token(sc, p, {**c, "client_secret": new}, cc).status_code == 200
    from control_plane.models import AuditEvent, StrataOauthClient

    with sc.app.state.platform.sessions() as db:
        row = db.get(StrataOauthClient, c["client_id"])
        assert row.secret_hash == hashlib.sha256(new.encode()).hexdigest()
        events = json.dumps([e.details for e in db.query(AuditEvent).all()], default=str)
        assert new not in events and c["client_secret"] not in events


def test_revoke_introspect_and_userinfo(sc, p):
    enable(sc, p)
    c = new_client(sc, p)
    pub = new_client(sc, p, name="SPA", client_type="public")
    alice = add_user(sc, p)
    t = sign_in_app(sc, p, c, alice)
    intro = lambda tok, who=c: sc.post(f"{p['base']}/auth/v1/oauth/introspect", data={"token": tok},  # noqa: E731
                                       auth=(who["client_id"], who["client_secret"]))
    r = intro(t["access_token"])
    assert r.status_code == 200 and r.json()["active"] is True and r.json()["sub"] == alice["id"]
    assert r.json()["client_id"] == c["client_id"] and r.json()["username"] == alice["email"]
    assert intro(t["refresh_token"]).json()["active"] is True
    assert intro("garbage").json() == {"active": False}
    assert sc.post(f"{p['base']}/auth/v1/oauth/introspect", data={"token": t["access_token"],
                                                                  "client_id": pub["client_id"]}).status_code == 401
    other = new_client(sc, p, name="Other")
    assert intro(t["access_token"], other).json() == {"active": False}  # not its token
    u = sc.get(f"{p['base']}/auth/v1/oauth/userinfo", headers=bearer(t["access_token"]))
    assert u.status_code == 200 and u.json() == {"sub": alice["id"], "email": alice["email"], "email_verified": True}
    t_noid = sign_in_app(sc, p, c, alice, scope="email")
    assert "refresh_token" not in t_noid  # no offline_access, no refresh token
    r = sc.get(f"{p['base']}/auth/v1/oauth/userinfo", headers=bearer(t_noid["access_token"]))
    assert r.status_code == 403 and 'error="insufficient_scope"' in r.headers["www-authenticate"]
    assert sc.get(f"{p['base']}/auth/v1/oauth/userinfo").status_code == 401
    # Revoking by another client does nothing (and still answers 200).
    assert sc.post(f"{p['base']}/auth/v1/oauth/revoke", data={"token": t["access_token"]},
                   auth=(other["client_id"], other["client_secret"])).status_code == 200
    assert intro(t["access_token"]).json()["active"] is True
    assert sc.post(f"{p['base']}/auth/v1/oauth/revoke", data={"token": t["access_token"]},
                   auth=(c["client_id"], c["client_secret"])).status_code == 200
    assert intro(t["access_token"]).json()["active"] is False and intro(t["refresh_token"]).json()["active"] is False
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t["access_token"])).status_code == 401
    tp = sign_in_app(sc, p, pub, alice)
    assert sc.post(f"{p['base']}/auth/v1/oauth/revoke", data={"token": tp["refresh_token"], "client_id": pub["client_id"]}
                   ).status_code == 200
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(tp["access_token"])).status_code == 401


def test_tokens_are_bound_to_their_project_audience_and_key(sc, p, oapp):
    """TM-OAUTHSRV-9 (audience confusion between projects and resources) and TM-OAUTHSRV-5 (token
    forgery): another project's token, an MCP token at the REST API, an ID token, an HS256 token
    signed with the public key, a token from a removed key — all refused."""
    enable(sc, p)
    c = new_client(sc, p)
    alice = add_user(sc, p)
    t = sign_in_app(sc, p, c, alice)
    q = make_project(sc, oapp, name="other", email="other@example.com")
    enable(sc, q)
    cq = new_client(sc, q)
    tq = sign_in_app(sc, q, cq, add_user(sc, q))
    assert sc.get(f"{q['base']}/rest/v1/", headers=bearer(tq["access_token"])).status_code == 200
    assert sc.get(f"{q['base']}/rest/v1/", headers=bearer(t["access_token"])).status_code == 401
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(tq["access_token"])).status_code == 401
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t["id_token"])).status_code == 401
    tm = sign_in_app(sc, p, c, alice, scope="mcp", resource=f"{PUBLIC}/p/{p['pid']}/mcp")
    assert claims(tm["access_token"])["aud"] == f"{PUBLIC}/p/{p['pid']}/mcp"
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(tm["access_token"])).status_code == 401
    # Tampering: claims edited, alg swapped to HS256 with the public key as the secret.
    h, b, s = t["access_token"].split(".")
    body = claims(t["access_token"])
    body["sub"] = "00000000-0000-0000-0000-000000000001"
    forged = h + "." + base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode() + "." + s
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(forged)).status_code == 401
    import hmac as _hmac

    jwk = sc.get(f"{p['base']}/auth/v1/oauth/jwks").json()["keys"][0]
    hh = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "kid": jwk["kid"], "typ": "at+jwt"}).encode()).rstrip(b"=").decode()
    mac = _hmac.new(json.dumps(jwk).encode(), f"{hh}.{b}".encode(), hashlib.sha256).digest()
    hs = f"{hh}.{b}." + base64.urlsafe_b64encode(mac).rstrip(b"=").decode()
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(hs)).status_code == 401
    # A service_role key with an OAuth token is still the service role (the server's choice);
    # an anon key with it is the user.
    assert sc.get(f"{p['base']}/rest/v1/", headers={**p["anon"], **bearer(t["access_token"])}).status_code == 200
    assert sc.get(f"{p['base']}/rest/v1/", headers={"apikey": q["anon_key"], **bearer(t["access_token"])}).status_code == 401
    # Key rotation: old tokens keep working until the retired key is removed.
    v = sc.post(f"/strata/v1/projects/{p['pid']}/oauth/keys/rotate", headers=p["h"]).json()
    assert [k["status"] for k in v["keys"]] == ["retired", "active"]
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t["access_token"])).status_code == 200
    t_new = sign_in_app(sc, p, c, alice)
    assert json.loads(base64.urlsafe_b64decode(t_new["access_token"].split(".")[0] + "=="))["kid"] == v["keys"][1]["kid"]
    assert len(sc.get(f"{p['base']}/auth/v1/oauth/jwks").json()["keys"]) == 2
    assert sc.delete(f"/strata/v1/projects/{p['pid']}/oauth/keys/{v['keys'][1]['kid']}", headers=p["h"]).status_code == 404
    assert sc.delete(f"/strata/v1/projects/{p['pid']}/oauth/keys/{v['keys'][0]['kid']}", headers=p["h"]).status_code == 200
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t["access_token"])).status_code == 401
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t_new["access_token"])).status_code == 200
    # Rotating the project's API keys (a new generation) ends OAuth tokens too.
    assert sc.post(f"/strata/v1/projects/{p['pid']}/api:rotate", headers=p["h"]).status_code == 200
    assert sc.get(f"{p['base']}/rest/v1/", headers=bearer(t_new["access_token"])).status_code == 401
    # Removing the app ends its tokens.
    t_q2 = sign_in_app(sc, q, cq, add_user(sc, q, "carol@example.com", "carol-password"))
    assert sc.delete(f"/strata/v1/projects/{q['pid']}/oauth/clients/{cq['client_id']}", headers=q["h"]).status_code == 200
    assert sc.get(f"{q['base']}/rest/v1/", headers=bearer(t_q2["access_token"])).status_code == 401


def test_an_apps_token_cannot_manage_the_users_account(sc, p):
    """TM-OAUTHSRV-13: a third-party token reaches the user's data under RLS, not the account."""
    enable(sc, p)
    c = new_client(sc, p)
    alice = add_user(sc, p)
    t = sign_in_app(sc, p, c, alice)
    h = {**p["anon"], **bearer(t["access_token"])}
    assert sc.post(f"{p['base']}/auth/v1/factors", json={"factor_type": "totp"}, headers=h).status_code == 403
    assert sc.post(f"{p['base']}/auth/v1/logout", headers=h).status_code == 403
    assert sc.get(f"{p['base']}/auth/v1/user", headers=h).status_code == 403
    assert sc.get(f"{p['base']}/auth/v1/oauth/grants", headers=h).status_code == 403
    assert sc.post(f"{p['base']}/pg/v1/query", json={"query": "select 1"}, headers=h).status_code in (401, 403)


# ---- sign-in paths -----------------------------------------------------------------------------------

def test_hosted_sign_in_with_a_second_factor_gives_aal2(sc, p):
    enable(sc, p)
    c = new_client(sc, p)
    alice = add_user(sc, p)
    s = sc.post(f"{p['base']}/auth/v1/token?grant_type=password", json={"email": alice["email"], "password": alice["password"]},
                headers=p["anon"]).json()
    me = {**p["anon"], **bearer(s["access_token"])}
    f = sc.post(f"{p['base']}/auth/v1/factors", json={"factor_type": "totp"}, headers=me).json()
    ch = sc.post(f"{p['base']}/auth/v1/factors/{f['id']}/challenge", headers=me).json()
    secret = f["totp"]["secret"]
    assert sc.post(f"{p['base']}/auth/v1/factors/{f['id']}/verify", json={"challenge_id": ch["id"],
                   "code": mfa.totp(secret, time.time() - 30)}, headers=me).status_code == 200
    v = secrets.token_urlsafe(48)
    r = sc.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v), follow_redirects=False)
    page = sc.get(r.headers["location"])
    aid = qs(r.headers["location"])["authorization_id"]
    r = sc.post(f"{p['base']}/auth/v1/oauth/signin", data={"authorization_id": aid, "t": form_t(page.text),
                                                            "email": alice["email"], "password": alice["password"]})
    assert r.status_code == 200 and "authenticator app" in r.text
    assert sc.post(f"{p['base']}/auth/v1/oauth/signin/mfa", data={"authorization_id": aid, "t": form_t(r.text),
                                                                   "code": "000000"}).status_code == 401
    r = sc.post(f"{p['base']}/auth/v1/oauth/signin/mfa", data={"authorization_id": aid, "t": form_t(r.text),
                                                                "code": mfa.totp(secret, time.time())}, follow_redirects=False)
    assert r.status_code == 303 and "/oauth/consent" in r.headers["location"], r.text
    page = sc.get(r.headers["location"])
    r = sc.post(f"{p['base']}/auth/v1/oauth/consent", data={"authorization_id": aid, "t": form_t(page.text),
                                                             "decision": "allow"}, follow_redirects=False)
    t = exchange(sc, p, c, qs(r.headers["location"])["code"], v).json()
    at = claims(t["access_token"])
    assert at["aal"] == "aal2" and [m["method"] for m in at["amr"]] == ["password", "totp"]
    assert claims(t["id_token"])["acr"] == "aal2"


def test_hosted_sign_in_with_a_provider_and_a_magic_link(sc, p, idp):
    """The hosted page uses the project's sign-in providers and magic links; their redirect goes only
    to this exact return URL (not an open redirect), and the code it carries needs the server-side
    verifier."""
    enable(sc, p)
    google_on(sc, p)
    c = new_client(sc, p)
    v = secrets.token_urlsafe(48)
    r = sc.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v), follow_redirects=False)
    signin = r.headers["location"]
    aid = qs(signin)["authorization_id"]
    page = sc.get(signin)
    link = re.search(r'href="([^"]*signin/provider[^"]*)"', page.text).group(1).replace("&amp;", "&")
    assert "Continue with Google" in page.text
    r = sc.get(link, follow_redirects=False)
    assert r.status_code == 302 and "/auth/v1/authorize?provider=google" in r.headers["location"]
    r = sc.get(r.headers["location"], follow_redirects=False)
    assert r.status_code == 302, r.text
    params = idp.approve(r.headers["location"], {"sub": "g-77", "email": "gina@example.com", "email_verified": True,
                                                  "name": "Gina"}, "google")
    back = sc.get(f"{p['base']}/auth/v1/callback", params=params, follow_redirects=False)
    assert back.status_code == 303 and back.headers["location"].startswith(
        f"{PUBLIC}/p/{p['pid']}/auth/v1/oauth/signin/return?authorization_id="), back.headers["location"]
    r = sc.get(back.headers["location"], follow_redirects=False)
    assert r.status_code == 303 and "/oauth/consent" in r.headers["location"], r.text
    page = sc.get(r.headers["location"])
    assert "gina@example.com" in page.text
    r = sc.post(f"{p['base']}/auth/v1/oauth/consent", data={"authorization_id": aid, "t": form_t(page.text),
                                                             "decision": "allow"}, follow_redirects=False)
    t = exchange(sc, p, c, qs(r.headers["location"])["code"], v).json()
    assert claims(t["access_token"])["amr"][0]["method"] == "oauth"
    # The return URL is only allowed for this project, exactly.
    for bad in (f"https://evil.test/p/{p['pid']}/auth/v1/oauth/signin/return?authorization_id={'a' * 43}",
                f"{PUBLIC}/p/prj_other/auth/v1/oauth/signin/return?authorization_id={'a' * 43}",
                f"{PUBLIC}/p/{p['pid']}/auth/v1/oauth/signin/return?authorization_id={'a' * 43}&x=https://evil.test"):
        r = sc.get(f"{p['base']}/auth/v1/authorize", params={"provider": "google", "redirect_to": bad,
                                                            "code_challenge": s256(v), "code_challenge_method": "S256"},
                   follow_redirects=False)
        assert r.status_code == 422, bad
    # Magic link: requested on the hosted page, opened in the same browser.
    if True:
        b = TestClient(sc.app, base_url=PUBLIC)
        v2 = secrets.token_urlsafe(48)
        r = b.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v2), follow_redirects=False)
        aid = qs(r.headers["location"])["authorization_id"]
        page = b.get(r.headers["location"])
        r = b.post(f"{p['base']}/auth/v1/oauth/signin/email", data={"authorization_id": aid, "t": form_t(page.text),
                                                                     "email": "mo@example.com"})
        assert r.status_code == 200 and "we sent you a link" in r.text
        ml = re.search(r'href="([^"]*type=magiclink[^"]*)"', r.text).group(1).replace("&amp;", "&")
        landing = b.get(ml)
        tok = re.search(r'name=token value="([^"]+)"', landing.text).group(1)
        r = b.post(urlsplit(ml).path, data={"token": tok, "type": "magiclink"}, follow_redirects=False)
        assert r.status_code == 303 and "/oauth/signin/return" in r.headers["location"], r.text
        r = b.get(r.headers["location"], follow_redirects=False)
        assert "/oauth/consent" in r.headers["location"], r.text


def test_the_apps_own_sign_in_page_uses_the_authorization_api(sc, p):
    """With a sign-in page set, /authorize sends the browser there; the app uses its user's own
    session (never an OAuth token) to read and answer the request; aal/amr come from that session."""
    enable(sc, p)
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/oauth", json={"login_url": "https://evil.test/login"}, headers=p["h"])
    assert r.status_code == 422  # must be one of the project's own origins
    enable(sc, p, login_url=APP + "/oauth/consent")
    c = new_client(sc, p)
    alice = add_user(sc, p)
    v = secrets.token_urlsafe(48)
    if True:
        fresh = TestClient(sc.app, base_url=PUBLIC)
        r = fresh.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v), follow_redirects=False)
    loc = r.headers["location"]
    assert loc.startswith(APP + "/oauth/consent?authorization_id=")
    aid = qs(loc)["authorization_id"]
    s = sc.post(f"{p['base']}/auth/v1/token?grant_type=password", json={"email": alice["email"], "password": alice["password"]},
                headers=p["anon"]).json()
    me = {**p["anon"], **bearer(s["access_token"])}
    d = sc.get(f"{p['base']}/auth/v1/oauth/authorizations/{aid}", headers=me)
    assert d.status_code == 200, d.text
    d = d.json()
    assert d["client"]["name"] == "Acme Reader" and d["client"]["verified"] and "redirect_url" not in d
    assert [x["name"] for x in d["scopes"]] == ["openid", "email", "profile", "offline_access"]
    bob = add_user(sc, p, "bob@example.com", "bob-password")
    sb = sc.post(f"{p['base']}/auth/v1/token?grant_type=password", json={"email": bob["email"], "password": bob["password"]},
                 headers=p["anon"]).json()
    assert sc.get(f"{p['base']}/auth/v1/oauth/authorizations/{aid}",
                  headers={**p["anon"], **bearer(sb["access_token"])}).status_code == 403  # bound to alice
    r = sc.post(f"{p['base']}/auth/v1/oauth/authorizations/{aid}/consent", json={"action": "approve"}, headers=me)
    assert r.status_code == 200, r.text
    back = qs(r.json()["redirect_url"])
    assert r.json()["redirect_url"].startswith(CB) and back["state"] == "st-123"
    t = exchange(sc, p, c, back["code"], v).json()
    assert claims(t["access_token"])["amr"][0]["method"] == "password"
    if True:
        fresh = TestClient(sc.app, base_url=PUBLIC)
        r = fresh.get(f"{p['base']}/auth/v1/oauth/authorize", params=auth_params(c, v), follow_redirects=False)
    aid2 = qs(r.headers["location"])["authorization_id"]
    assert sc.get(f"{p['base']}/auth/v1/oauth/authorizations/{aid2}", headers=bearer(t["access_token"])).status_code == 403
    d = sc.get(f"{p['base']}/auth/v1/oauth/authorizations/{aid2}", headers=me).json()
    assert d["redirect_url"].startswith(CB)  # already allowed: straight back with a code


# ---- dynamic registration and plan limits --------------------------------------------------------

def test_dynamic_client_registration(sc, p, oapp):
    """TM-OAUTHSRV-11 (DCR abuse): off by default; public clients with PKCE only, the built-in scopes
    only, https or loopback redirects, rate-limited per address; listed as dynamic and unverified;
    the owner reviews or removes them."""
    reg = f"{p['base']}/auth/v1/oauth/register"
    assert sc.post(reg, json={"redirect_uris": [CB]}).status_code == 404
    v = enable(sc, p, dynamic_registration=True)
    assert sc.get(f"{p['base']}/.well-known/oauth-authorization-server").json()["registration_endpoint"].endswith(
        "/auth/v1/oauth/register")
    assert v["client_limit"] == {"used": 0, "limit": 3, "plan": "free"}
    assert sc.post(reg, json={"redirect_uris": [CB], "token_endpoint_auth_method": "client_secret_basic"}
                   ).json()["error"] == "invalid_client_metadata"
    assert sc.post(reg, json={"redirect_uris": ["http://evil.test/cb"]}).json()["error"] == "invalid_redirect_uri"
    assert sc.post(reg, json={"redirect_uris": ["com.evil.app:/cb"]}).json()["error"] == "invalid_redirect_uri"
    assert sc.post(reg, json={"redirect_uris": [CB], "grant_types": ["client_credentials"]}
                   ).json()["error"] == "invalid_client_metadata"
    oapp.state.strata_oauth_dcr = None  # a fresh rate-limit bucket for the rest
    r = sc.post(reg, json={"client_name": "Claude-like MCP client", "redirect_uris": ["http://127.0.0.1:33418/cb"],
                           "scope": "mcp offline_access"})
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["token_endpoint_auth_method"] == "none" and "client_secret" not in d and d["scope"] == "mcp offline_access"
    listed = sc.get(f"/strata/v1/projects/{p['pid']}/oauth", headers=p["h"]).json()["clients"]
    assert [(x["client_id"], x["dynamic"], x["verified"], x["client_type"]) for x in listed] == \
        [(d["client_id"], True, False, "public")]
    # Free plan: 3 apps, dynamic ones included (a plan limit, shown with the project's limits).
    new_client(sc, p, name="A")
    new_client(sc, p, name="B")
    new_client(sc, p, expect=429, name="C")
    assert sc.post(reg, json={"redirect_uris": [CB]}).status_code == 429
    lim = sc.get(f"/v1/projects/{p['pid']}/limits", headers=p["h"])
    if lim.status_code == 200:
        assert any(x["name"] == "oauth_clients" and x["limit"] == 3 for x in lim.json()["items"])
    # The owner marks it reviewed, or removes it.
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/oauth/clients/{d['client_id']}", json={"verified": True}, headers=p["h"])
    assert r.json()["verified"] is True
    assert sc.delete(f"/strata/v1/projects/{p['pid']}/oauth/clients/{d['client_id']}", headers=p["h"]).status_code == 200
    # Rate limit: five registrations per address, then 429.
    sc.delete(f"/strata/v1/projects/{p['pid']}/oauth/clients/{listed[0]['client_id']}", headers=p["h"])
    oapp.state.strata_oauth_dcr = None
    for name in ("A", "B"):
        cid = next(x["client_id"] for x in sc.get(f"/strata/v1/projects/{p['pid']}/oauth", headers=p["h"]).json()["clients"]
                   if x["name"] == name)
        sc.delete(f"/strata/v1/projects/{p['pid']}/oauth/clients/{cid}", headers=p["h"])
    codes = []
    for i in range(6):
        r = sc.post(reg, json={"redirect_uris": [CB]})
        codes.append(r.status_code)
        if r.status_code == 201:
            sc.delete(f"/strata/v1/projects/{p['pid']}/oauth/clients/{r.json()['client_id']}", headers=p["h"])
    assert codes == [201] * 5 + [429]


def test_pro_projects_have_no_app_limit(sc, oapp):
    q = make_project(sc, oapp, plan="pro", email="pro@example.com")
    v = enable(sc, q)
    assert v["client_limit"]["limit"] is None
    for i in range(5):
        new_client(sc, q, name=f"App {i}")


# ---- MCP authorization ---------------------------------------------------------------------------

def test_mcp_authorization_with_project_oauth_tokens(sc, p):
    """TM-OAUTHSRV-15: the MCP server advertises its protected-resource metadata, takes this project's
    tokens for the MCP resource with the mcp scope, and gives the user only RLS-filtered, read-only
    tools. Agent tokens keep working."""
    enable(sc, p)
    c = new_client(sc, p)
    alice, bob = add_user(sc, p), add_user(sc, p, "bob@example.com", "bob-password")
    sql(sc, p, NOTES_SQL)
    sql(sc, p, f"insert into public.notes (user_id, body) values ('{alice['id']}', 'alice note'), ('{bob['id']}', 'bob note')")
    mcp = f"{p['base']}/mcp"
    rpc = lambda m, tok=None, params=None: sc.post(mcp, json={"jsonrpc": "2.0", "id": 1, "method": m,  # noqa: E731
                                                              "params": params or {}},
                                                   headers=bearer(tok) if tok else {})
    r = rpc("initialize")
    prm = f"{PUBLIC}/p/{p['pid']}/.well-known/oauth-protected-resource"
    assert r.status_code == 401 and f'resource_metadata="{prm}"' in r.headers["www-authenticate"]
    m = sc.get(f"/p/{p['pid']}/.well-known/oauth-protected-resource").json()
    assert m["resource"] == f"{PUBLIC}/p/{p['pid']}/mcp" and m["authorization_servers"] == [f"{PUBLIC}/p/{p['pid']}/auth/v1"]
    assert "mcp" in m["scopes_supported"]
    assert sc.get(f"/.well-known/oauth-protected-resource/p/{p['pid']}/mcp").json() == m
    # An API-audience token, or one without the mcp scope, isn't enough.
    t_api = sign_in_app(sc, p, c, alice)
    r = rpc("tools/list", t_api["access_token"])
    assert r.status_code == 401 and 'error="invalid_token"' in r.headers["www-authenticate"]
    res = f"{PUBLIC}/p/{p['pid']}/mcp"
    t_noscope = sign_in_app(sc, p, c, alice, scope="openid", resource=res)
    r = rpc("tools/list", t_noscope["access_token"])
    assert r.status_code == 403 and 'error="insufficient_scope"' in r.headers["www-authenticate"]
    t = sign_in_app(sc, p, c, alice, scope="mcp offline_access", resource=res)
    assert claims(t["access_token"])["aud"] == res
    r = rpc("initialize", t["access_token"])
    assert r.status_code == 200 and r.json()["result"]["serverInfo"]["name"] == "strata-shop"
    tools = {x["name"] for x in rpc("tools/list", t["access_token"]).json()["result"]["tools"]}
    assert tools == {"whoami", "list_tables", "execute_sql"}  # no migrations, logs, keys or advisors
    r = rpc("tools/call", t["access_token"], {"name": "execute_sql", "arguments": {"query": "select body from public.notes"}})
    assert r.json()["result"]["structuredContent"]["rows"] == [["alice note"]], r.text  # RLS applies
    r = rpc("tools/call", t["access_token"], {"name": "execute_sql",
                                              "arguments": {"query": "insert into public.notes (body) values ('x')"}})
    assert r.json()["result"]["isError"] is True and "read-only" in r.text
    r = rpc("tools/call", t["access_token"], {"name": "execute_sql",
                                              "arguments": {"query": "select count(*) from auth.users"}})
    assert r.json()["result"]["isError"] is True
    r = rpc("tools/call", t["access_token"], {"name": "apply_migration", "arguments": {"name": "x", "query": "select 1"}})
    assert r.json()["error"]["code"] == -32602
    who = rpc("tools/call", t["access_token"], {"name": "whoami"}).json()["result"]["structuredContent"]
    assert who["user_id"] == alice["id"] and who["client_id"] == c["client_id"]
    tables = rpc("tools/call", t["access_token"], {"name": "list_tables"}).json()["result"]["structuredContent"]["tables"]
    assert {x["name"] for x in tables} >= {"notes", "reports"}
    # The refreshed token keeps the MCP audience; revoking the grant stops the MCP client.
    t2 = token(sc, p, c, {"grant_type": "refresh_token", "refresh_token": t["refresh_token"]}).json()
    assert claims(t2["access_token"])["aud"] == res and rpc("ping", t2["access_token"]).status_code == 200
    sc.delete(f"/strata/v1/projects/{p['pid']}/oauth/grants", params={"client_id": c["client_id"]}, headers=p["h"])
    r = rpc("tools/call", t2["access_token"], {"name": "whoami"})
    assert r.json()["result"]["structuredContent"]["user_id"] == alice["id"]  # whoami reads the token only
    r = rpc("tools/call", t2["access_token"], {"name": "list_tables"})
    assert "revoked" in json.dumps(r.json())
    # Agent tokens are untouched.
    a = sc.post(f"/strata/v1/projects/{p['pid']}/agents", json={"name": "ci"}, headers=p["h"])
    assert a.status_code == 201, a.text
    r = rpc("tools/list", a.json()["token"])
    assert r.status_code == 200 and "get_advisors" in json.dumps(r.json())


# ---- CORS --------------------------------------------------------------------------------------------

def test_cors_for_the_project_api(sc, p):
    """TM-OAUTHSRV-14 (CORS misconfiguration): exact origins from the site URL and allow-list (and
    the extra ones set), no credentials, a real preflight, Vary: Origin; a disallowed origin gets
    nothing; /pg never; '*' only for anon-key public reads when turned on."""
    rest = f"{p['base']}/rest/v1/reports"
    sql(sc, p, NOTES_SQL)

    def pre(url, origin, method="GET", headers="apikey, authorization, content-type"):
        return sc.options(url, headers={"Origin": origin, "Access-Control-Request-Method": method,
                                        "Access-Control-Request-Headers": headers})

    r = pre(rest, APP)
    assert r.status_code == 204 and r.headers["access-control-allow-origin"] == APP
    assert "access-control-allow-credentials" not in r.headers and r.headers["access-control-max-age"] == "600"
    assert {"apikey", "authorization", "content-type", "prefer", "range", "x-client-info"} <= \
        {x.strip() for x in r.headers["access-control-allow-headers"].split(",")}
    assert "PATCH" in r.headers["access-control-allow-methods"] and "Origin" in r.headers["vary"]
    assert pre(rest, "http://localhost:3000").headers["access-control-allow-origin"] == "http://localhost:3000"
    r = pre(rest, "https://evil.test")
    assert r.status_code == 403 and "access-control-allow-origin" not in r.headers
    assert pre(rest, "https://app.example.com:8443").status_code == 403  # exact: the port counts
    assert pre(rest, APP, headers="x-evil").status_code == 403
    r = sc.get(rest, headers={"Origin": APP, **p["anon"]})
    assert r.headers["access-control-allow-origin"] == APP and "Origin" in r.headers["vary"]
    r = sc.get(rest, headers={"Origin": "https://evil.test", **p["anon"]})
    assert r.status_code == 200 and "access-control-allow-origin" not in r.headers and "Origin" in r.headers["vary"]
    # The admin SQL endpoint: no CORS at all.
    r = pre(f"{p['base']}/pg/v1/query", APP, method="POST")
    assert "access-control-allow-origin" not in r.headers
    # Extra origins; '*' isn't an origin.
    assert sc.patch(f"/strata/v1/projects/{p['pid']}/oauth", json={"cors_origins": ["*"]}, headers=p["h"]).status_code == 422
    v = sc.patch(f"/strata/v1/projects/{p['pid']}/oauth", json={"cors_origins": ["https://partner.example.org/"]},
                 headers=p["h"]).json()
    assert v["cors_origins"] == ["https://partner.example.org"] and "https://partner.example.org" in v["cors_allowed"]
    assert pre(rest, "https://partner.example.org").status_code == 204
    # Public reads from anywhere: off by default; on, only GET with the anon key and nothing else.
    sql(sc, p, "create policy \"anyone\" on public.reports for select using (true)")
    r = sc.get(rest, headers={"Origin": "https://blog.test", **p["anon"]})
    assert "access-control-allow-origin" not in r.headers
    sc.patch(f"/strata/v1/projects/{p['pid']}/oauth", json={"cors_public_read": True}, headers=p["h"])
    r = sc.get(rest, headers={"Origin": "https://blog.test", **p["anon"]})
    assert r.headers["access-control-allow-origin"] == "*" and r.json() == [{"id": 1, "title": "Quarterly"}]
    r = pre(rest, "https://blog.test", headers="apikey")
    assert r.status_code == 204 and r.headers["access-control-allow-origin"] == "*"
    assert "authorization" not in r.headers["access-control-allow-headers"]
    assert pre(rest, "https://blog.test", headers="apikey, authorization").status_code == 403
    assert pre(rest, "https://blog.test", method="POST", headers="apikey").status_code == 403
    r = sc.get(rest, headers={"Origin": "https://blog.test", **p["service"]})
    assert "access-control-allow-origin" not in r.headers  # never with service_role
    r = sc.get(rest, headers={"Origin": "https://blog.test", **p["anon"], "Authorization": "Bearer x.y.z"})
    assert "access-control-allow-origin" not in r.headers
    # The OAuth endpoints a browser app calls accept its redirect URIs' origins; metadata is public.
    enable(sc, p)
    new_client(sc, p, name="SPA", client_type="public", redirect_uris=["https://spa.example.net/cb"])
    assert pre(f"{p['base']}/auth/v1/oauth/token", "https://spa.example.net", method="POST",
               headers="content-type").status_code == 204
    assert pre(f"{p['base']}/rest/v1/notes", "https://spa.example.net").status_code == 403
    r = sc.get(f"{p['base']}/.well-known/oauth-authorization-server", headers={"Origin": "https://anything.test"})
    assert r.headers["access-control-allow-origin"] == "*"


# ---- cleanup -----------------------------------------------------------------------------------------

def test_deleting_the_project_removes_its_oauth_server(sc, p):
    enable(sc, p)
    c = new_client(sc, p)
    sign_in_app(sc, p, c, add_user(sc, p))
    from control_plane.models import Secret, StrataOauthClient, StrataOauthKey, StrataOauthServer
    from control_plane.strata.dataplane import purge

    with sc.app.state.platform.sessions() as db:
        from control_plane.models import Project

        proj = db.get(Project, p["pid"])
        kref = db.query(StrataOauthKey).filter_by(project_id=p["pid"]).one().secret_ref
        purge(db, sc.app.state.platform, proj)
        db.commit()
        assert db.query(StrataOauthClient).filter_by(project_id=p["pid"]).count() == 0
        assert db.query(StrataOauthKey).filter_by(project_id=p["pid"]).count() == 0
        assert db.get(StrataOauthServer, p["pid"]) is None
        assert db.get(Secret, kref.split("/")[-1].split("#")[0]).deleted_at is not None


def test_enterprise_mcp_tools_reach_app_users_only_when_offered_and_only_read_only(sc, p, oapp, dns, monkeypatch):
    """TM-EC-17 for OAuth MCP tokens: the project's Teradata Enterprise MCP tools run with the
    project's own Enterprise MCP token, not as the user, so an app's users get none of them unless
    the owner offers them ("app users"), and then only the read-only ones."""
    from control_plane import outbound
    from control_plane.strata.teradata import emcp as E
    from tests.fake_teradata_emcp import HOST, FakeEnterpriseMCP, route
    from tests.test_strata import run

    srv = FakeEnterpriseMCP("4.0.0")
    monkeypatch.setattr(outbound, "request", route(outbound.request, srv))
    dns[HOST] = "34.120.0.10"
    E._cache.clear()
    try:
        r = sc.post(f"/v1/projects/{p['pid']}/services", json={"service": "ec"}, headers=p["h"])
        assert r.status_code == 202, r.text
        run(oapp, 12)

        def put(**kw):
            return sc.put(f"/strata/v1/projects/{p['pid']}/ec/emcp", headers=p["h"],
                          json={"base_url": f"https://{HOST}", "version": "4.0.0", "token": srv.token, **kw})

        assert put().status_code == 200
        enable(sc, p)
        c = new_client(sc, p)
        alice = add_user(sc, p)
        t = sign_in_app(sc, p, c, alice, scope="mcp", resource=f"{PUBLIC}/p/{p['pid']}/mcp")["access_token"]

        def rpc(m, params=None):
            return sc.post(f"{p['base']}/mcp", headers=bearer(t),
                           json={"jsonrpc": "2.0", "id": 1, "method": m, "params": params or {}}).json()

        assert {x["name"] for x in rpc("tools/list")["result"]["tools"]} == {"whoami", "list_tables", "execute_sql"}
        r = rpc("tools/call", {"name": "tdmcp_base_readQuery", "arguments": {"sql": "SELECT 1"}})
        assert r["error"]["code"] == -32602 and not getattr(srv, "calls_made", [])
        assert put(app_users=True).status_code == 200
        names = {x["name"] for x in rpc("tools/list")["result"]["tools"]}
        assert {"tdmcp_base_readQuery", "tdmcp_base_tableList", "tdmcp_dba_tableSpace"} <= names
        assert "tdmcp_sql_executeStatement" not in names
        r = rpc("tools/call", {"name": "tdmcp_base_readQuery", "arguments": {"sql": "SELECT 1"}})
        assert r["result"]["isError"] is False and srv.calls_made[-1]["auth"] == f"Bearer {srv.token}"
        r = rpc("tools/call", {"name": "tdmcp_sql_executeStatement", "arguments": {"sql": "DELETE FROM t"}})
        assert r["error"]["code"] == -32602 and len(srv.calls_made) == 1
        assert t not in json.dumps(srv.requests)  # the user's token never goes to Enterprise MCP
    finally:
        E._cache.clear()
        srv.close()


def test_an_operator_grant_makes_no_oauth_app_secret_or_redirect(sc, p):
    """Operators repair through a time-limited grant and never take a credential that outlives it
    (the operator-scope rule): no new OAuth app (its client secret), no secret rotation, no change of
    where an app's users' sign-ins go. Reading the apps and other edits still work."""
    from tests.conftest import ADMIN, auth

    enable(sc, p)
    c = new_client(sc, p)
    tid = sc.get(f"/v1/projects/{p['pid']}", headers=p["h"]).json()["tenant_id"]
    admin = auth(ADMIN)
    op = sc.post("/v1/platform/operators", json={"name": "SRE", "email": "sre@cp.example"}, headers=admin).json()
    g = sc.post("/v1/platform/operator-grants", headers=admin, json={
        "operator_id": op["principal_id"], "tenant_id": tid, "role": "editor", "reason": "ticket 91", "ttl_s": 600})
    assert g.status_code == 201, g.text
    oh = auth(op["token"])
    base = f"/strata/v1/projects/{p['pid']}/oauth/clients"
    refused = {
        "create": sc.post(base, headers=oh, json={"name": "Ops", "redirect_uris": ["https://ops.example/cb"]}),
        "rotate": sc.post(f"{base}/{c['client_id']}/secret", headers=oh),
        "redirect": sc.patch(f"{base}/{c['client_id']}", headers=oh, json={"redirect_uris": ["https://ops.example/cb"]}),
    }
    bad = {k: (r.status_code, r.text[:160]) for k, r in refused.items()
           if not (r.status_code == 403 and r.json()["error"]["details"].get("policy") == "operator-scope")}
    assert not bad, bad
    r = sc.patch(f"{base}/{c['client_id']}", headers=oh, json={"name": "Acme Reader (renamed)"})
    assert r.status_code == 200, r.text
