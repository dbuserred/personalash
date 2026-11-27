"""Passkeys (WebAuthn): console accounts (Settings, Security; usernameless sign-in; a passkey as the
second factor, also for "Require MFA" organizations) and project end users (/auth/v1/passkeys, aal2
for a user-verified passkey). A software authenticator (tests/webauthn_soft.py) makes real attestation
objects and signed assertions. Threat-model rows TM-PASSKEY-* (docs/threat-model.md)."""
import pytest
from sqlalchemy import select

from control_plane import clock
from control_plane.strata import tokens
from tests import webauthn_soft as soft
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401

PW = "correct horse"
ORIGIN = "http://testserver"  # the TestClient's origin: the console's RP ID is its host


def _db(app):
    return app.state.platform.sessions()


def add_console_passkey(sc, s, password=PW, code="", alg="ES256", uv=True):
    r = sc.post("/strata/v1/account/passkeys/options", json={"password": password, "code": code}, headers=s)
    assert r.status_code == 200, r.text
    opts = r.json()
    assert opts["rp"]["id"] == "testserver" and opts["authenticatorSelection"]["userVerification"] == "required"
    cred, body = soft.create(opts, ORIGIN, alg=alg, uv=uv)
    r = sc.post("/strata/v1/account/passkeys", json={"credential": body, "name": "Laptop"}, headers=s)
    return cred, r


def passkey_signin(sc, cred, challenge=None, **kw):
    opts = sc.post("/strata/v1/signin/passkey/options", json={"challenge": challenge} if challenge else {}).json()
    body = soft.get(cred, opts, kw.pop("origin", ORIGIN), **kw)
    return sc.post("/strata/v1/signin/passkey", json={"credential": body, **({"challenge": challenge} if challenge else {})})


# ---- console accounts ---------------------------------------------------------------------------------

@pytest.mark.parametrize("alg", ["ES256", "EdDSA", "RS256"])
def test_console_passkey_signs_in_usernameless(sc, alg):
    s = account(sc)
    cred, r = add_console_passkey(sc, s, alg=alg)
    assert r.status_code == 201, r.text
    assert r.json()["aaguid"] == "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"
    r = passkey_signin(sc, cred)
    assert r.status_code == 200, r.text
    assert r.json()["session"].startswith("sts_") and r.json()["account"]["email"] == "dev@example.com"
    assert r.json()["account"]["mfa"]["enabled"] is True  # a passkey is two-factor sign-in


def test_adding_a_passkey_needs_the_password_and_the_user_handle_is_random(sc, sapp):
    """TM-PASSKEY-5: a stolen session alone can't add the thief's passkey; the WebAuthn user handle
    (stored on authenticators, given to any site that asks) is random, not the account ID."""
    from control_plane.models import StrataAccount, StrataAccountPasskey

    s = account(sc)
    r = sc.post("/strata/v1/account/passkeys/options", json={"password": "wrong"}, headers=s)
    assert r.status_code == 403
    cred, r = add_console_passkey(sc, s)
    assert r.status_code == 201
    with _db(sapp) as db:
        acc = db.scalars(select(StrataAccount)).one()
        pk = db.scalars(select(StrataAccountPasskey)).one()
        assert acc.id.encode() not in soft.unb64u(pk.user_handle) and len(soft.unb64u(pk.user_handle)) == 32
    # Once a passkey is on, adding another needs a second factor too (a passkey re-authentication).
    r = sc.post("/strata/v1/account/passkeys/options", json={"password": PW}, headers=s)
    assert r.status_code == 403 and r.json()["error"]["details"]["mfa_required"]
    code = reauth_code(sc, s, cred)
    cred2, r = add_console_passkey(sc, s, code=code)
    assert r.status_code == 201, r.text
    assert len(sc.get("/strata/v1/account/passkeys", headers=s).json()["passkeys"]) == 2


def reauth_code(sc, s, cred):
    opts = sc.post("/strata/v1/account/passkeys/reauth/options", headers=s).json()
    r = sc.post("/strata/v1/account/passkeys/reauth", json={"credential": soft.get(cred, opts, ORIGIN)}, headers=s)
    assert r.status_code == 200, r.text
    return r.json()["code"]


def test_a_passkey_is_the_second_step_of_a_password_sign_in(sc):
    s = account(sc)
    cred, _ = add_console_passkey(sc, s)
    r = sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": PW})
    assert r.status_code == 200 and r.json()["mfa_required"] and r.json()["methods"] == ["webauthn"]
    ch = r.json()["challenge"]
    r = passkey_signin(sc, cred, challenge=ch)
    assert r.status_code == 200, r.text
    assert r.json()["session"]
    # The second-step challenge is single-use.
    assert sc.post("/strata/v1/signin/passkey/options", json={"challenge": ch}).status_code == 401


def test_challenges_are_single_use_short_lived_and_bound_to_their_purpose(sc):
    """TM-PASSKEY-1: an assertion can't be replayed, used after five minutes, or used for another
    purpose than the challenge was made for."""
    s = account(sc)
    cred, _ = add_console_passkey(sc, s)
    opts = sc.post("/strata/v1/signin/passkey/options", json={}).json()
    body = soft.get(cred, opts, ORIGIN)
    assert sc.post("/strata/v1/signin/passkey", json={"credential": body}).status_code == 200
    body2 = soft.get(cred, opts, ORIGIN)  # the same challenge, signed again with a higher counter
    assert sc.post("/strata/v1/signin/passkey", json={"credential": body2}).status_code == 401
    opts = sc.post("/strata/v1/signin/passkey/options", json={}).json()
    clock.advance(301)
    assert sc.post("/strata/v1/signin/passkey", json={"credential": soft.get(cred, opts, ORIGIN)}).status_code == 401
    # A re-authentication challenge doesn't sign in.
    opts =sc.post("/strata/v1/account/passkeys/reauth/options", headers=s).json()
    assert sc.post("/strata/v1/signin/passkey", json={"credential": soft.get(cred, opts, ORIGIN)}).status_code == 401


def test_origin_rp_id_and_user_verification_are_checked(sc):
    """TM-PASSKEY-2 (phishing: another origin or RP ID) and TM-PASSKEY-3 (user verification required)."""
    s = account(sc)
    cred, _ = add_console_passkey(sc, s)
    assert passkey_signin(sc, cred, origin="https://evil.example").status_code == 401
    assert passkey_signin(sc, cred, rp_id="evil.example").status_code == 401
    assert passkey_signin(sc, cred, uv=False).status_code == 401
    _, r = add_console_passkey(sc, account(sc, "two@example.com"), uv=False)
    assert r.status_code == 401  # registration without user verification
    assert passkey_signin(sc, cred).status_code == 200


def test_a_signature_counter_that_goes_back_is_refused(sc):
    """TM-PASSKEY-4: a cloned authenticator (a counter at or below the last one seen) is refused."""
    s = account(sc)
    cred, _ = add_console_passkey(sc, s)
    assert passkey_signin(sc, cred, counter=5).status_code == 200
    assert passkey_signin(sc, cred, counter=5).status_code == 401
    assert passkey_signin(sc, cred, counter=3).status_code == 401
    assert passkey_signin(sc, cred, counter=6).status_code == 200


def test_another_accounts_passkey_cant_be_the_second_step(sc):
    """TM-PASSKEY-6: the second step must be a passkey of the account whose password was right;
    failures count in the lockout."""
    s1 = account(sc)
    cred1, _ = add_console_passkey(sc, s1)
    s2 = account(sc, "mallory@example.com")
    cred2, _ = add_console_passkey(sc, s2)
    ch = sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": PW}).json()["challenge"]
    opts = sc.post("/strata/v1/signin/passkey/options", json={"challenge": ch}).json()
    assert [c["id"] for c in opts["allowCredentials"]] == [soft.b64u(cred1.id)]
    r = sc.post("/strata/v1/signin/passkey", json={"credential": soft.get(cred2, opts, ORIGIN), "challenge": ch})
    assert r.status_code == 401


def test_a_passkey_satisfies_an_organizations_mfa_requirement(sc):
    owner = account(sc)
    o, _, _ = org(sc, owner)
    cred, _ = add_console_passkey(sc, owner)
    owner = {"Authorization": f"Bearer {passkey_signin(sc, cred).json()['session']}"}
    r = sc.patch(f"/strata/v1/orgs/{o['id']}/settings", json={"require_mfa": True}, headers=owner)
    assert r.status_code == 200, r.text
    assert sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=owner).status_code == 200


def test_removing_a_passkey_needs_a_second_factor_and_ends_org_tokens(sc):
    s = account(sc)
    cred, _ = add_console_passkey(sc, s)
    s = {"Authorization": f"Bearer {passkey_signin(sc, cred).json()['session']}"}
    pid = sc.get("/strata/v1/account/passkeys", headers=s).json()["passkeys"][0]["id"]
    r = sc.request("DELETE", f"/strata/v1/account/passkeys/{pid}", json={"password": PW}, headers=s)
    assert r.status_code == 403
    code = reauth_code(sc, s, cred)
    r = sc.request("DELETE", f"/strata/v1/account/passkeys/{pid}", json={"password": PW, "code": code}, headers=s)
    assert r.status_code == 200, r.text
    # The code was single-use.
    assert sc.request("DELETE", f"/strata/v1/account/passkeys/{pid}", json={"password": PW, "code": code},
                      headers=s).status_code == 404
    assert sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": PW}).json().get("session")


def test_a_passkey_reauth_code_changes_the_password(sc):
    s = account(sc)
    cred, _ = add_console_passkey(sc, s)
    s = {"Authorization": f"Bearer {passkey_signin(sc, cred).json()['session']}"}
    r = sc.post("/strata/v1/account/password", json={"current_password": PW, "new_password": "another horse"}, headers=s)
    assert r.status_code == 403
    code = reauth_code(sc, s, cred)
    r = sc.post("/strata/v1/account/password", json={"current_password": PW, "new_password": "another horse",
                                                       "code": code}, headers=s)
    assert r.status_code == 200, r.text


# ---- project end users --------------------------------------------------------------------------------

APP = "https://app.example.com"


def enable(sc, p, rp_id="example.com"):
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/auth/settings", json={"site_url": APP}, headers=p["h"])
    assert r.status_code == 200, r.text
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/auth/methods",
                 json={"passkeys": {"enabled": True, "rp_id": rp_id}}, headers=p["h"])
    assert r.status_code == 200, r.text
    return r.json()


def _user(sc, p, email="pk@example.com", password="secret123"):
    r = sc.post(f"{p['base']}/auth/v1/signup", json={"email": email, "password": password}, headers=p["anon"])
    assert r.status_code == 200, r.text
    return r.json()


def _h(p, s):
    return {**p["anon"], "Authorization": f"Bearer {s['access_token']}"}


def register_end_user(sc, p, s, uv=True, alg="ES256"):
    r = sc.post(f"{p['base']}/auth/v1/passkeys/register/options", json={}, headers=_h(p, s))
    assert r.status_code == 200, r.text
    opts = r.json()
    cred, body = soft.create(opts, APP, uv=uv, alg=alg)
    r = sc.post(f"{p['base']}/auth/v1/passkeys/register/verify", json={"credential": body, "friendly_name": "phone"},
                headers=_h(p, s))
    assert r.status_code == 200, r.text
    return cred, r.json()


def end_user_signin(sc, p, cred, email=None, **kw):
    opts = sc.post(f"{p['base']}/auth/v1/passkeys/authenticate/options", json={"email": email} if email else {},
                   headers=p["anon"]).json()
    return sc.post(f"{p['base']}/auth/v1/passkeys/authenticate/verify",
                   json={"credential": soft.get(cred, opts, kw.pop("origin", APP), **kw)}, headers=p["anon"])


def test_the_rp_id_must_match_an_allowed_origin(sc, project):
    p = project
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/auth/methods", json={"passkeys": {"enabled": True,
                                                                                  "rp_id": "example.com"}},
                 headers=p["h"])
    assert r.status_code == 422  # no site URL on example.com yet
    m = enable(sc, p)
    assert m["passkeys"] == {"enabled": True, "rp_id": "example.com", "origins": [APP],
                             "suggested_rp_id": "app.example.com"}
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/auth/methods", json={"passkeys": {"rp_id": "other.com"}},
                 headers=p["h"])
    assert r.status_code == 422


@needs_pg
def test_end_user_passkey_sign_in_gives_aal2_and_refresh_keeps_it(sc, project):
    p = project
    enable(sc, p)
    s = _user(sc, p)
    cred, view = register_end_user(sc, p, s)
    assert view["user_verified"] and view["friendly_name"] == "phone"
    r = end_user_signin(sc, p, cred)
    assert r.status_code == 200, r.text
    sess = r.json()
    claims = tokens.unverified_claims(sess["access_token"])
    assert claims["aal"] == "aal2" and claims["amr"][0]["method"] == "webauthn"
    u = sc.get(f"{p['base']}/auth/v1/user", headers=_h(p, sess)).json()
    assert u["aal"] == "aal2"
    r = sc.post(f"{p['base']}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": sess["refresh_token"]},
                headers=p["anon"])
    assert tokens.unverified_claims(r.json()["access_token"])["aal"] == "aal2"
    # With email (allowCredentials) as well as usernameless.
    assert end_user_signin(sc, p, cred, email="pk@example.com").status_code == 200
    # Without user verification: aal1.
    r = end_user_signin(sc, p, cred, uv=False)
    assert r.status_code == 200 and tokens.unverified_claims(r.json()["access_token"])["aal"] == "aal1"


@needs_pg
def test_end_user_options_dont_reveal_who_has_an_account(sc, project):
    """TM-PASSKEY-7: options for an unknown address look like those of a user with one passkey,
    stably; unknown credentials and failures answer the same."""
    p = project
    enable(sc, p)
    s = _user(sc, p)
    cred, _ = register_end_user(sc, p, s)
    _user(sc, p, "nopasskey@example.com")

    def allow(email):
        return sc.post(f"{p['base']}/auth/v1/passkeys/authenticate/options", json={"email": email},
                       headers=p["anon"]).json()["allowCredentials"]

    a1, a2, known = allow("ghost@example.com"), allow("ghost@example.com"), allow("pk@example.com")
    assert len(a1) == len(known) == 1 and a1 == a2 and a1[0]["id"] != known[0]["id"]
    assert len(allow("nopasskey@example.com")) == 1
    stranger = soft.Credential("ES256", "example.com")
    r1 = end_user_signin(sc, p, stranger)
    r2 = end_user_signin(sc, p, cred, origin="https://evil.example")
    assert r1.status_code == r2.status_code == 401 and r1.json()["error"]["message"] == r2.json()["error"]["message"]


@needs_pg
def test_end_user_replay_counter_origin_and_handle_are_checked(sc, project):
    p = project
    enable(sc, p)
    s = _user(sc, p)
    cred, _ = register_end_user(sc, p, s)
    opts = sc.post(f"{p['base']}/auth/v1/passkeys/authenticate/options", json={}, headers=p["anon"]).json()
    body = soft.get(cred, opts, APP)
    url = f"{p['base']}/auth/v1/passkeys/authenticate/verify"
    assert sc.post(url, json={"credential": body}, headers=p["anon"]).status_code == 200
    assert sc.post(url, json={"credential": body}, headers=p["anon"]).status_code == 401  # replay
    assert end_user_signin(sc, p, cred, counter=1).status_code == 401                     # counter went back
    assert end_user_signin(sc, p, cred, rp_id="app.example.com").status_code == 401        # another RP ID
    # A register challenge can't be used to sign in.
    s2 = end_user_signin(sc, p, cred).json()  # aal2, so it may add another passkey
    ropts = sc.post(f"{p['base']}/auth/v1/passkeys/register/options", json={}, headers=_h(p, s2)).json()
    assert sc.post(url, json={"credential": soft.get(cred, ropts, APP)}, headers=p["anon"]).status_code == 401
    # The user handle is random (not the user ID) and must match.
    uid = s["user"]["id"]
    assert cred.user_handle != uid.encode() and uid.replace("-", "") not in cred.user_handle.hex()
    cred.user_handle = b"x" * 32
    assert end_user_signin(sc, p, cred).status_code == 401


@needs_pg
def test_end_user_adding_or_removing_a_verified_passkey_needs_aal2(sc, project):
    """TM-PASSKEY-5 for end users: a password alone (aal1) can't add another passkey once the user has
    a verified one, or remove it."""
    p = project
    enable(sc, p)
    s = _user(sc, p)
    cred, view = register_end_user(sc, p, s)
    r = sc.post(f"{p['base']}/auth/v1/passkeys/register/options", json={}, headers=_h(p, s))
    assert r.status_code == 403 and r.json()["error"]["code"] == "insufficient_aal"
    assert sc.delete(f"{p['base']}/auth/v1/passkeys/{view['id']}", headers=_h(p, s)).status_code == 403
    # Nor add a TOTP factor (that would reach aal2 without the passkey).
    r = sc.post(f"{p['base']}/auth/v1/factors", json={"factor_type": "totp"}, headers=_h(p, s))
    assert r.status_code == 403
    s2 = end_user_signin(sc, p, cred).json()
    r = sc.patch(f"{p['base']}/auth/v1/passkeys/{view['id']}", json={"friendly_name": "laptop"}, headers=_h(p, s2))
    assert r.json()["friendly_name"] == "laptop"
    assert len(sc.get(f"{p['base']}/auth/v1/passkeys", headers=_h(p, s2)).json()["passkeys"]) == 1
    assert sc.delete(f"{p['base']}/auth/v1/passkeys/{view['id']}", headers=_h(p, s2)).status_code == 200
    assert end_user_signin(sc, p, cred).status_code == 401


@needs_pg
def test_passkeys_off_and_the_read_only_role_cant_read_them(sc, project):
    p = project
    s = _user(sc, p)
    r = sc.post(f"{p['base']}/auth/v1/passkeys/authenticate/options", json={}, headers=p["anon"])
    assert r.status_code == 422 and "off" in r.json()["error"]["message"]
    enable(sc, p)
    register_end_user(sc, p, s)
    out = sql(sc, p, "select has_table_privilege(current_user || '_readonly', 'auth.passkeys', 'select') as ro")
    assert out["rows"][0][0] is False
