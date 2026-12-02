"""Regressions in sign-in and accounts: the console's accounts, invitations and team (strata/accounts.py,
strata/team.py), and a project's end users (strata/dataplane.py, strata/endusers.py, strata/phone.py)."""
from control_plane import clock
from control_plane.strata import phone
from control_plane.strata.dataplane import signed_out_since
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401
from tests.test_strata_oauth import cidp, console_google, dns, idp, oapp, oc  # noqa: F401
from tests.test_strata_phone import configure, otp, verify
from tests.test_strata_team import PW, bearer, invite, join, members, team, token_of  # noqa: F401


# ---- email change to an address with an abandoned (unconfirmed) sign-up ---------------------------------

def test_email_change_to_an_address_with_an_abandoned_unconfirmed_signup_is_possible(sc):
    # Someone (maybe the user themself) started a sign-up with new@example.com and never confirmed it.
    r = sc.post("/strata/v1/signup", json={"email": "new@example.com", "password": "abandoned-pw"})
    assert r.status_code == 202
    clock.advance(3600 * 24)  # long abandoned: every link expired
    s = account(sc, "old@example.com")
    r = sc.post("/strata/v1/account/email", json={"email": "new@example.com", "password": "correct horse"},
                headers=s)
    assert r.status_code == 202, r.text
    # The reply says a link was sent ("check_your_email"), but none is: the change can never happen.
    assert "delivery" in r.json(), r.json()
    # Following the link finishes the change; the abandoned sign-up is set aside.
    token = r.json()["delivery"]["link"].split("token=")[1]
    r = sc.post("/strata/v1/verify", json={"token": token, "password": "correct horse"})
    assert r.status_code == 200, r.text
    assert r.json()["account"]["email"] == "new@example.com"
    assert sc.post("/strata/v1/signin", json={"email": "new@example.com", "password": "abandoned-pw"}).status_code == 401
    assert sc.post("/strata/v1/signin", json={"email": "new@example.com", "password": "correct horse"}).status_code == 200


def test_email_change_to_an_address_with_a_live_pending_signup_still_sends_nothing(sc):
    r = sc.post("/strata/v1/signup", json={"email": "live@example.com", "password": "pending-pw"})
    assert r.status_code == 202
    s = account(sc, "old3@example.com")
    r = sc.post("/strata/v1/account/email", json={"email": "live@example.com", "password": "correct horse"},
                headers=s)
    assert r.status_code == 202 and "delivery" not in r.json(), r.json()


def test_control_email_change_to_a_fresh_address_shows_the_link(sc):
    s = account(sc, "old2@example.com")
    r = sc.post("/strata/v1/account/email", json={"email": "fresh@example.com", "password": "correct horse"}, headers=s)
    assert r.status_code == 202 and "delivery" in r.json(), r.json()


# ---- invitations: an owner demoted to admin leaves dead "pending" owner invitations ----------------------

def test_owner_invitations_of_a_demoted_owner_are_not_listed_as_pending_with_a_dead_link(sc, sapp, team):
    oid = team["oid"]
    s2 = join(sc, team["s"], oid, "second@example.com", "owner")  # a second owner
    inv = invite(sc, s2, oid, "boss@example.com", "owner")["results"][0]
    dev = invite(sc, s2, oid, "dev@example.com", "developer")["results"][0]
    second_id = next(m["account_id"] for m in members(sc, team["s"], oid)["items"] if m["email"] == "second@example.com")
    r = sc.patch(f"/strata/v1/orgs/{oid}/members/{second_id}", json={"role": "admin"}, headers=team["s"])
    assert r.status_code == 200, r.text
    listed = sc.get(f"/strata/v1/orgs/{oid}/invitations", headers=team["s"]).json()["items"]
    row = next((i for i in listed if i["email"] == "boss@example.com"), None)
    lookup = sc.post("/strata/v1/invitations/lookup", json={"token": token_of(inv)})
    # Consistent state expected: either the invitation still works, or it is no longer "pending"
    # (revoked: no longer listed at all).
    assert lookup.status_code == 200 or row is None or row["state"] != "pending", (row, lookup.json())
    # An invitation an administrator may still grant stays, and still works.
    assert any(i["email"] == "dev@example.com" and i["state"] == "pending" for i in listed)
    assert sc.post("/strata/v1/invitations/lookup", json={"token": token_of(dev)}).status_code == 200


# ---- invitations: an expired invitation plus a new one for the same address ------------------------------

def test_reinviting_after_expiry_doesnt_leave_two_invitations_for_one_address(sc, sapp, team):
    oid = team["oid"]
    first = invite(sc, team["s"], oid, "late@example.com")["results"][0]
    clock.advance(8 * 86400)
    r = sc.post("/strata/v1/signin", json={"email": "owner@example.com", "password": "correct horse"})
    s = bearer(r.json()["session"])
    again = invite(sc, s, oid, "late@example.com")["results"][0]
    assert again["status"] == "invited" and again["id"] == first["id"]  # the same invitation, refreshed
    clock.advance(61)  # past the once-a-minute resend limit (the invite just sent it)
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations/{first['id']}/resend", headers=s)
    assert r.status_code == 200, r.text
    listed = [i for i in sc.get(f"/strata/v1/orgs/{oid}/invitations", headers=s).json()["items"]
              if i["email"] == "late@example.com"]
    assert len(listed) == 1, [(i["id"], i["state"]) for i in listed]
    assert listed[0]["state"] == "pending"


# ---- a removed member invited again can come back ---------------------------------------------------------

def test_removed_member_can_be_invited_again_and_rejoin(sc, sapp, team):
    oid = team["oid"]
    s2 = join(sc, team["s"], oid, "back@example.com")
    aid = next(m["account_id"] for m in members(sc, team["s"], oid)["items"] if m["email"] == "back@example.com")
    assert sc.delete(f"/strata/v1/orgs/{oid}/members/{aid}", headers=team["s"]).status_code == 200
    res = invite(sc, team["s"], oid, "back@example.com")["results"][0]
    assert res["status"] == "invited"
    r = sc.post("/strata/v1/invitations/accept", json={"token": token_of(res)}, headers=s2)
    assert r.status_code == 200, r.text
    r = sc.post(f"/strata/v1/orgs/{oid}/token", headers=s2)
    assert r.status_code == 200, r.text
    h = bearer(r.json()["token"])
    assert sc.get(f"/v1/projects/{team['pid']}", headers=h).status_code == 200


# ---- role change takes effect at once ----------------------------------------------------------------------

def test_role_change_applies_to_the_next_org_token_without_signing_in_again(sc, sapp, team):
    oid = team["oid"]
    s2 = join(sc, team["s"], oid, "ro@example.com", "read_only")
    aid = next(m["account_id"] for m in members(sc, team["s"], oid)["items"] if m["email"] == "ro@example.com")
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{aid}", json={"role": "admin"}, headers=team["s"]).status_code == 200
    r = sc.post(f"/strata/v1/orgs/{oid}/token", headers=s2)
    assert r.status_code == 200 and r.json()["organization"]["role"] == "admin"
    me = sc.get("/strata/v1/me", headers=s2).json()
    assert me["organizations"][0]["role"] == "admin"


# ---- Google-only accounts and two-factor ------------------------------------------------------------------

def test_a_google_signup_account_can_turn_on_two_factor(oc, oapp, cidp):
    r = console_google(oc, cidp, {"sub": "g-77", "email": "goog@example.com", "email_verified": True})
    assert r.status_code == 200, r.text
    s = {"Authorization": f"Bearer {r.json()['session']}"}
    # The account has no password (google$). Turning on an authenticator app asks for one.
    r = oc.post("/strata/v1/mfa/totp", json={"password": ""}, headers=s)
    assert r.status_code == 200, r.text


def test_a_google_account_with_an_old_session_is_asked_to_sign_in_again_never_locked(oc, oapp, cidp):
    user = {"sub": "g-78", "email": "goog2@example.com", "email_verified": True}
    r = console_google(oc, cidp, user)
    assert r.status_code == 200, r.text
    assert r.json()["account"]["has_password"] is False and r.json()["account"]["signin_provider"] == "Google"
    s = {"Authorization": f"Bearer {r.json()['session']}"}
    clock.advance(6 * 60)
    for _ in range(12):  # more than the lockout's ten
        r = oc.post("/strata/v1/mfa/totp", json={"password": ""}, headers=s)
        assert r.status_code == 403, r.text
        err = r.json()["error"]
        assert err["details"]["reauth_required"] and "Google" in err["next_step"], err
    # Not paused: signing in again with Google is enough.
    r = console_google(oc, cidp, user)
    assert r.status_code == 200, r.text
    s = {"Authorization": f"Bearer {r.json()['session']}"}
    assert oc.post("/strata/v1/mfa/totp", json={"password": ""}, headers=s).status_code == 200


def test_a_password_account_still_needs_its_password_for_two_factor(sc):
    s = account(sc, "pw@example.com")
    r = sc.post("/strata/v1/mfa/totp", json={"password": ""}, headers=s)
    assert r.status_code == 403 and r.json()["error"]["message"] == "wrong password", r.text
    assert sc.post("/strata/v1/mfa/totp", json={"password": "correct horse"}, headers=s).status_code == 200


# ---- end users ---------------------------------------------------------------------------------------------

def test_a_uk_number_written_with_the_trunk_zero_is_the_same_number():
    # "+44 (0)20 ..." is how UK numbers are commonly written; the (0) isn't dialled internationally
    # and isn't part of the E.164 number.
    assert phone.normalize("+44 (0)20 7946 0958") == phone.normalize("+44 20 7946 0958") == "+442079460958"
    assert phone.normalize("0044 (0)20 7946 0958") == "+442079460958"
    # Numbers without "(0)" are as before.
    assert phone.normalize("+1 (415) 555-0123") == "+14155550123"
    assert phone.normalize("+44 20 7946 0958") == "+442079460958"


def test_sign_out_everywhere_compares_to_the_microsecond_and_old_tokens_by_the_second():
    out = 1_800_000_000_500_000  # signed out half a second into a second
    assert signed_out_since({"iat": 1_800_000_000, "iat_us": 1_800_000_000_400_000}, out)
    assert signed_out_since({"iat": 1_800_000_000, "iat_us": out}, out)
    assert not signed_out_since({"iat": 1_800_000_000, "iat_us": out + 1}, out)
    assert not signed_out_since({"iat": 1_800_000_000, "iat_us": 1}, None)
    # A token issued before iat_us existed: whole seconds, as before.
    assert not signed_out_since({"iat": 1_800_000_000}, out)
    assert signed_out_since({"iat": 1_799_999_999}, out)


@needs_pg
def test_pending_user_isnt_stuck_when_confirm_email_is_turned_off(sc, project):
    p = project
    sc.patch(f"/strata/v1/projects/{p['pid']}/auth/settings", json={"confirm_email": True}, headers=p["h"])
    r = sc.post(f"{p['base']}/auth/v1/signup", json={"email": "late@example.com", "password": "secret-pw"},
                headers=p["anon"])
    assert r.status_code == 200 and r.json()["confirmation_required"], r.text
    # The owner turns "Confirm email" off (e.g. mail isn't set up yet).
    sc.patch(f"/strata/v1/projects/{p['pid']}/auth/settings", json={"confirm_email": False}, headers=p["h"])
    signin = sc.post(f"{p['base']}/auth/v1/token?grant_type=password",
                     json={"email": "late@example.com", "password": "secret-pw"}, headers=p["anon"])
    resend = sc.post(f"{p['base']}/auth/v1/resend", json={"type": "signup", "email": "late@example.com"},
                     headers=p["anon"])
    again = sc.post(f"{p['base']}/auth/v1/signup", json={"email": "late@example.com", "password": "secret-pw"},
                    headers=p["anon"])
    # Some way forward must exist: sign-in works, or a new link is sent, or signing up again works.
    assert signin.status_code == 200 or "delivery" in resend.json() or again.status_code == 200, \
        (signin.json(), resend.json(), again.json())
    assert signin.status_code == 200 and signin.json()["user"]["email_confirmed_at"], signin.text


@needs_pg
def test_pending_user_with_the_wrong_password_isnt_confirmed_and_confirm_on_still_refuses(sc, project):
    p = project
    sc.patch(f"/strata/v1/projects/{p['pid']}/auth/settings", json={"confirm_email": True}, headers=p["h"])
    sc.post(f"{p['base']}/auth/v1/signup", json={"email": "wait@example.com", "password": "secret-pw"},
            headers=p["anon"])
    r = sc.post(f"{p['base']}/auth/v1/token?grant_type=password",
                json={"email": "wait@example.com", "password": "secret-pw"}, headers=p["anon"])
    assert r.status_code == 403 and r.json()["error"]["code"] == "email_not_confirmed", r.text
    sc.patch(f"/strata/v1/projects/{p['pid']}/auth/settings", json={"confirm_email": False}, headers=p["h"])
    r = sc.post(f"{p['base']}/auth/v1/token?grant_type=password",
                json={"email": "wait@example.com", "password": "not-the-pw"}, headers=p["anon"])
    assert r.status_code == 401, r.text


@needs_pg
def test_a_phone_user_is_reported_as_a_phone_user(sc, project):
    p = project
    configure(sc, p)
    code = otp(sc, p, "+14155550123").json()["delivery"]["code"]
    s = verify(sc, p, code).json()
    me = sc.get(f"{p['base']}/auth/v1/user", headers={**p["anon"], "Authorization": f"Bearer {s['access_token']}"})
    assert me.status_code == 200, me.text
    am = me.json()["app_metadata"]
    assert am["provider"] == "phone" and "email" not in am["providers"], am


@needs_pg
def test_a_password_user_is_reported_as_an_email_user(sc, project):
    p = project
    r = sc.post(f"{p['base']}/auth/v1/signup", json={"email": "pw@example.com", "password": "secret-pw"},
                headers=p["anon"])
    assert r.status_code == 200, r.text
    me = sc.get(f"{p['base']}/auth/v1/user",
                headers={**p["anon"], "Authorization": f"Bearer {r.json()['access_token']}"}).json()
    assert me["app_metadata"] == {"provider": "email", "providers": ["email"]}, me["app_metadata"]


@needs_pg
def test_logout_everywhere_ends_an_access_token_issued_moments_before(sc, project):
    p = project
    r = sc.post(f"{p['base']}/auth/v1/signup", json={"email": "out@example.com", "password": "secret-pw"},
                headers=p["anon"])
    assert r.status_code == 200, r.text
    first = r.json()["access_token"]
    second = sc.post(f"{p['base']}/auth/v1/token?grant_type=password",
                     json={"email": "out@example.com", "password": "secret-pw"}, headers=p["anon"]).json()["access_token"]
    h2 = {**p["anon"], "Authorization": f"Bearer {second}"}
    assert sc.post(f"{p['base']}/auth/v1/logout", headers=h2).status_code == 204
    h1 = {**p["anon"], "Authorization": f"Bearer {first}"}
    assert sc.get(f"{p['base']}/auth/v1/user", headers=h1).status_code == 401
    # Signing in again straight away works.
    third = sc.post(f"{p['base']}/auth/v1/token?grant_type=password",
                    json={"email": "out@example.com", "password": "secret-pw"}, headers=p["anon"]).json()["access_token"]
    h3 = {**p["anon"], "Authorization": f"Bearer {third}"}
    assert sc.get(f"{p['base']}/auth/v1/user", headers=h3).status_code == 200
