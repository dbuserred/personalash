"""Threat-model findings for identity, sign-in and account security (TM-IDENTITY-*): each test
reproduces the finding against the unfixed code and checks the fix.

  TM-IDENTITY-1  Adding an authenticator app to a passkey-protected console account needed only
                 the password: a stolen session plus the password added the thief's own second
                 factor, which then passed every re-authentication.
  TM-IDENTITY-2  Login CSRF on console "Continue with Google" and "Continue with GitHub": a state and
                 code the attacker got for their own account, opened in the victim's browser,
                 signed the victim into the attacker's account (the dashboard switches silently).
  TM-IDENTITY-3  A social provider's verified email linked to a project end user who signs in with
                 SAML SSO, skipping the company's identity provider (its MFA and offboarding).
"""
from control_plane.strata import mfa
from tests.test_strata import account, needs_pg, sapp, sc  # noqa: F401
from tests.test_strata_github import _github_signin, c, gapp, gh  # noqa: F401
from tests.test_strata_oauth import (cidp, console_google, dns, google_on, idp, oapp, oc, proj,  # noqa: F401
                                     sign_in)
from tests.test_strata_passkeys import PW, add_console_passkey, reauth_code


# ---- TM-IDENTITY-1: a passkey account's second factor guards adding an authenticator app ------------------

def test_tm_identity_1_adding_totp_to_a_passkey_account_needs_a_second_factor(sc):
    """The account's only second factor is a passkey. Someone with its session and password (the
    TM-PASSKEY-5 precondition) must not be able to add their own authenticator app."""
    s = account(sc)
    cred, r = add_console_passkey(sc, s)
    assert r.status_code == 201, r.text
    # Password alone: refused, as adding a passkey is.
    r = sc.post("/strata/v1/mfa/totp", json={"password": PW}, headers=s)
    assert r.status_code == 403 and r.json()["error"]["details"]["mfa_required"], r.text
    # Without that check the thief's app would be confirmed and pass re-authentication.
    assert sc.get("/strata/v1/mfa", headers=s).json()["methods"] == ["webauthn"]
    # The owner, with the passkey (a `pkr_` code), can add an app.
    r = sc.post("/strata/v1/mfa/totp", json={"password": PW, "code": reauth_code(sc, s, cred)}, headers=s)
    assert r.status_code == 200, r.text
    r = sc.post("/strata/v1/mfa/totp/confirm", json={"code": mfa.totp(r.json()["secret"], _now())}, headers=s)
    assert r.status_code == 200, r.text
    # An account with no second factor at all still adds one with the password.
    s2 = account(sc, "plain@example.com")
    assert sc.post("/strata/v1/mfa/totp", json={"password": PW}, headers=s2).status_code == 200


def _now():
    from control_plane import clock

    return clock.now().timestamp()


# ---- TM-IDENTITY-2: console social sign-in is bound to the browser that started it ----------------------

def test_tm_identity_2_console_google_callback_needs_the_browser_that_started_it(oc, oapp, cidp):
    attacker = {"sub": "g-attacker", "email": "attacker@example.com", "email_verified": True}
    # The attacker starts a sign-in with their own Google account and stops before the callback.
    url = oc.post("/strata/v1/google/signin").json()["authorization_url"]
    params = cidp.approve(url, attacker, "console-google")
    # The victim's browser (no cookie of that sign-in) opens /dashboard/google/callback?state&code.
    oc.cookies.clear()
    r = oc.post("/strata/v1/google/callback", json=params)
    assert r.status_code == 401 and "session" not in r.text, r.text
    # Nor does a sign-in the victim started themselves make the attacker's state usable.
    url2 = oc.post("/strata/v1/google/signin").json()["authorization_url"]
    params2 = cidp.approve(url2, attacker, "console-google")
    oc.cookies.clear()
    oc.post("/strata/v1/google/signin")  # the victim's own, unfinished
    assert oc.post("/strata/v1/google/callback", json=params2).status_code == 401
    # The browser that started it finishes as before.
    assert console_google(oc, cidp, attacker).status_code == 200


def test_tm_identity_2_console_github_callback_needs_the_browser_that_started_it(c, gh, gapp):
    uid = gh.add_user("mallory", "mallory@example.com")
    url = c.post("/strata/v1/github/signin").json()["authorization_url"]
    code, state = gh.authorize(url, uid)
    c.cookies.clear()
    r = c.post("/strata/v1/github/callback", json={"state": state, "code": code})
    assert r.status_code == 401 and "session" not in r.text, r.text
    r = _github_signin(c, gh, uid)
    assert r.status_code == 200 and r.json()["session"].startswith("sts_"), r.text


def test_tm_identity_2_the_binding_cookie_is_httponly_and_not_the_state(oc, oapp, cidp):
    """The cookie is an HMAC of the state under a platform key: page scripts can't read it, it
    doesn't carry the state, and no one can make one for a state without the key."""
    r = oc.post("/strata/v1/google/signin")
    state = r.json()["authorization_url"].split("state=")[1].split("&")[0]
    cookie = r.headers["set-cookie"]
    assert "httponly" in cookie.lower() and "samesite=lax" in cookie.lower() and state not in cookie


# ---- TM-IDENTITY-3: social sign-in never links to an end user who signs in with SAML SSO ----------------

@needs_pg
def test_tm_identity_3_a_social_identity_cant_take_over_an_sso_user(oc, oapp, proj, idp):
    from control_plane.strata.dataplane import _owner, _run, project_db

    p = proj
    google_on(oc, p)
    with oapp.state.platform.sessions() as db:
        class R:  # project_db only needs the app and headers of a request
            app = oapp
            headers = {}
            client = None
        pdb = project_db(R(), db, p["pid"])

        def sso_user(conn):  # as the ACS makes one (strata/saml/routes.py)
            conn.execute("INSERT INTO auth.users (email, encrypted_password, email_confirmed_at) "
                         "VALUES ('alice@acme.com', 'sso$', now())")
            conn.execute("INSERT INTO auth.saml_identities (provider_id, name_id, user_id, email) "
                         "SELECT 'idp_1', 'alice@acme.com', id, email FROM auth.users WHERE email = 'alice@acme.com'")
        _run(pdb, _owner(pdb), sso_user)
    # A Google account with that (verified) address, e.g. kept by someone the company offboarded.
    out = sign_in(oc, p, idp, "google", {"sub": "7001", "email": "alice@acme.com", "email_verified": True})
    assert "access_token" not in out and out["error"]["error_code"] == "sso_required", out
    # Ordinary users still link by verified email.
    out = sign_in(oc, p, idp, "google", {"sub": "7002", "email": "bob@example.com", "email_verified": True})
    assert out.get("access_token"), out
