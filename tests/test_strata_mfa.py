"""Two-factor authentication: console accounts (TOTP and recovery codes, the two-step sign-in, an
organization's "Require MFA for members") and project end users (Supabase-style TOTP factors,
`aal` in tokens, `auth.aal()` in policies). Threat-model rows TM-ACCOUNTS-6..11 and 15."""
import base64
import hashlib
import json
import time

from sqlalchemy import select

from control_plane import clock
from control_plane.strata import mfa, qr, tokens
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401


# ---- the primitives ------------------------------------------------------------------------------------

def test_totp_matches_the_rfc_6238_vectors():
    key = b"12345678901234567890"  # RFC 6238 appendix B, SHA-1
    for t, want in [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                    (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")]:
        assert mfa.hotp(key, t // 30, digits=8) == want
    secret = base64.b32encode(key).decode()
    assert mfa.totp(secret, 59) == "287082"  # the 6-digit code is the last six digits


def test_a_code_is_accepted_one_step_either_side_and_never_for_an_old_step():
    s = mfa.new_secret()
    now = 1_700_000_000
    for drift in (-30, 0, 30):
        assert mfa.match(s, mfa.totp(s, now + drift), now) is not None
    assert mfa.match(s, mfa.totp(s, now - 60), now) is None and mfa.match(s, mfa.totp(s, now + 60), now) is None
    step = mfa.match(s, mfa.totp(s, now), now)
    assert mfa.match(s, mfa.totp(s, now), now, last_step=step) is None  # replay of the same step
    assert mfa.match(s, "12345", now) is None and mfa.match(s, "abcdef", now) is None


def test_secrets_and_recovery_codes_have_enough_entropy():
    secrets_ = {mfa.new_secret() for _ in range(50)}
    assert len(secrets_) == 50 and all(len(mfa._key(s)) == 20 for s in secrets_)  # 160 bits
    codes = mfa.new_recovery_codes()
    assert len(codes) == 10 == len(set(codes))
    assert all(len(mfa.normalize_recovery(c)) == 10 for c in codes)  # 10 symbols of 32: 50 bits each
    assert mfa.normalize_recovery(codes[0].upper().replace("-", " ")) == mfa.normalize_recovery(codes[0])


def test_the_qr_code_matches_a_reference_encoder():
    """Matrices compared with the `qrcode` package (7.4.2) for the same text, level M and mask."""
    def digest(text, mask):
        return hashlib.sha256("".join("1" if v else "0" for row in qr.matrix(text, mask) for v in row)
                              .encode()).hexdigest()

    uri = ("otpauth://totp/Strata:dev%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Strata"
           "&algorithm=SHA1&digits=6&period=30")
    assert digest(uri, 3) == "8bf18c67b597ccef2627cc560cab92aae3277b6fe95219ef19f3b7d1c4742908"
    assert digest("HELLO strata", 6) == "a2fcd917654de860f90a92d3345fbf8c075a97b545e160af82d6a6c969f2bb23"
    assert digest("q" * 300, 1) == "ddcebf1fbedf32ecbfeee6f7f7ecde99df156b8772feb45a7bc33de07508f9bb"
    assert qr.svg(uri).startswith("<svg") and "<script" not in qr.svg(uri)


# ---- console accounts ---------------------------------------------------------------------------------

PW = "correct horse"


def _code(secret, offset=0):
    return mfa.totp(secret, clock.now().timestamp() + offset)


def enrol(sc, s, password=PW):
    r = sc.post("/strata/v1/mfa/totp", json={"password": password}, headers=s)
    assert r.status_code == 200, r.text
    e = r.json()
    assert e["uri"].startswith("otpauth://totp/Strata:") and f"secret={e['secret']}" in e["uri"]
    r = sc.post("/strata/v1/mfa/totp/confirm", json={"code": _code(e["secret"])}, headers=s)
    assert r.status_code == 200, r.text
    clock.advance(30)  # the next code is a later step
    return e["secret"], r.json()["recovery_codes"]


def two_step(sc, email, code, password=PW):
    r = sc.post("/strata/v1/signin", json={"email": email, "password": password})
    assert r.status_code == 200 and r.json()["mfa_required"] and "session" not in r.json(), r.text
    return sc.post("/strata/v1/signin/mfa", json={"challenge": r.json()["challenge"], "code": code})


def _db(app):
    return app.state.platform.sessions()


def _audit(app, action):
    from control_plane.authz import AuditEvent

    with _db(app) as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.action == action)))


def test_enrolment_needs_the_password_and_a_code_and_the_secret_is_stored_encrypted(sc, sapp):
    from control_plane.models import StrataAccount, StrataMfaFactor

    s = account(sc)
    assert sc.post("/strata/v1/mfa/totp", json={"password": "nope"}, headers=s).status_code == 403
    e = sc.post("/strata/v1/mfa/totp", json={"password": PW}, headers=s).json()
    assert e["qr_svg"].startswith("<svg") and len(e["secret"]) == 32
    # Pending until a code is confirmed: signing in is still one step.
    assert sc.get("/strata/v1/mfa", headers=s).json()["enabled"] is False
    assert sc.post("/strata/v1/mfa/totp/confirm", json={"code": "000000"}, headers=s).status_code == 403
    r = sc.post("/strata/v1/mfa/totp/confirm", json={"code": _code(e["secret"])}, headers=s)
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) == 10
    st = sc.get("/strata/v1/mfa", headers=s).json()
    assert st["enabled"] and st["recovery_codes_left"] == 10
    me = sc.get("/strata/v1/me", headers=s).json()
    assert me["mfa"] == {"enabled": True}
    # Never returned again, never stored in the clear (TM-ACCOUNTS-9).
    assert e["secret"] not in json.dumps(st) + json.dumps(me)
    with _db(sapp) as db:
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == "dev@example.com")).one()
        row = db.get(StrataMfaFactor, acc.id)
        assert e["secret"] not in row.secret_enc and sapp.state.platform.vault.decrypt_str(row.secret_enc) == e["secret"]
        from control_plane.models import StrataRecoveryCode

        stored = [c.code_hash for c in db.scalars(select(StrataRecoveryCode).where(StrataRecoveryCode.account_id == acc.id))]
        assert len(stored) == 10 and not any(mfa.normalize_recovery(c) in h for c in r.json()["recovery_codes"]
                                             for h in stored)
    # Starting again while it's on is refused: turn it off first.
    assert sc.post("/strata/v1/mfa/totp", json={"password": PW}, headers=s).status_code == 409
    assert _audit(sapp, "account.mfa_enroll")


def test_enrolling_ends_other_sessions(sc):
    s = account(sc)
    other = {"Authorization": "Bearer " + sc.post("/strata/v1/signin", json={"email": "dev@example.com",
                                                                            "password": PW}).json()["session"]}
    enrol(sc, s)
    assert sc.get("/strata/v1/me", headers=s).status_code == 200
    assert sc.get("/strata/v1/me", headers=other).status_code == 401


def test_sign_in_takes_two_steps_and_no_session_or_org_token_comes_before_the_second(sc):
    s = account(sc)
    o, _, _ = org(sc, s)
    secret, _ = enrol(sc, s)
    r = sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": PW})
    body = r.json()
    assert r.status_code == 200 and body["mfa_required"] and "session" not in body and "account" not in body
    ch = {"Authorization": f"Bearer {body['challenge']}"}
    assert sc.get("/strata/v1/me", headers=ch).status_code == 401  # a challenge isn't a session
    assert sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=ch).status_code == 401
    r = sc.post("/strata/v1/signin/mfa", json={"challenge": body["challenge"], "code": _code(secret)})
    assert r.status_code == 200 and r.json()["session"].startswith("sts_")
    # The challenge is single-use (TM-ACCOUNTS-8).
    clock.advance(30)
    assert sc.post("/strata/v1/signin/mfa", json={"challenge": body["challenge"],
                                                  "code": _code(secret)}).status_code == 401


def test_a_challenge_expires_after_five_minutes(sc):
    s = account(sc)
    secret, _ = enrol(sc, s)
    ch = sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": PW}).json()["challenge"]
    clock.advance(5 * 60 + 1)
    r = sc.post("/strata/v1/signin/mfa", json={"challenge": ch, "code": _code(secret)})
    assert r.status_code == 401 and "expired" in r.json()["error"]["message"]


def test_the_same_totp_code_is_never_accepted_twice(sc):
    """TM-ACCOUNTS-6: a code seen once (shoulder, proxy log) can't be replayed within its step."""
    s = account(sc)
    secret, _ = enrol(sc, s)
    code = _code(secret)
    assert two_step(sc, "dev@example.com", code).status_code == 200
    assert two_step(sc, "dev@example.com", code).status_code == 401
    clock.advance(30)
    assert two_step(sc, "dev@example.com", _code(secret)).status_code == 200


def test_wrong_codes_count_in_the_same_lockout_as_passwords(sc):
    """TM-ACCOUNTS-7: ten wrong codes lock the account like ten wrong passwords; then even the
    right password and code are refused until the lock ends."""
    s = account(sc)
    secret, _ = enrol(sc, s)
    ch = sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": PW}).json()["challenge"]
    for i in range(10):
        assert sc.post("/strata/v1/signin/mfa", json={"challenge": ch, "code": "%06d" % i}).status_code == 401
    assert sc.post("/strata/v1/signin/mfa", json={"challenge": ch, "code": _code(secret)}).status_code == 401
    assert sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": PW}).status_code == 401
    clock.advance(16 * 60)
    assert two_step(sc, "dev@example.com", _code(secret)).status_code == 200


def test_a_correct_password_does_not_reset_the_count_of_wrong_codes(sc, sapp):
    """TM-ACCOUNTS-7: with the password, an attacker could otherwise make 9 guesses, sign in with
    the password again to clear the count, and guess forever."""
    from control_plane.models import StrataAccount

    s = account(sc)
    secret, _ = enrol(sc, s)
    for _ in range(3):
        ch = sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": PW}).json()["challenge"]
        for _ in range(3):
            sc.post("/strata/v1/signin/mfa", json={"challenge": ch, "code": "999999" if _code(secret) != "999999" else "111111"})
    ch = sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": PW}).json()["challenge"]
    sc.post("/strata/v1/signin/mfa", json={"challenge": ch, "code": "000000" if _code(secret) != "000000" else "111111"})
    with _db(sapp) as db:  # the tenth wrong code locked it
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == "dev@example.com")).one()
        assert acc.locked_until is not None and acc.locked_until > clock.now()
    assert len(_audit(sapp, "account.mfa_failed")) == 10


def test_recovery_codes_work_once_are_audited_and_mailed(sc, sapp):
    s = account(sc)
    _, codes = enrol(sc, s)
    r = two_step(sc, "dev@example.com", codes[0].upper())
    assert r.status_code == 200 and r.json()["recovery_codes_left"] == 9
    assert r.json()["notice"]["subject"] == "A Strata recovery code was used"  # show-links mode: in the reply
    assert two_step(sc, "dev@example.com", codes[0]).status_code == 401
    assert _audit(sapp, "account.mfa_recovery_code_used")


def test_regenerating_recovery_codes_needs_a_fresh_totp_code(sc, sapp):
    s = account(sc)
    secret, codes = enrol(sc, s)
    # A recovery code isn't enough here, and a wrong code is refused.
    assert sc.post("/strata/v1/mfa/recovery-codes", json={"code": codes[1]}, headers=s).status_code == 403
    assert sc.post("/strata/v1/mfa/recovery-codes", json={"code": "123456" if _code(secret) != "123456" else "654321"},
                   headers=s).status_code == 403
    r = sc.post("/strata/v1/mfa/recovery-codes", json={"code": _code(secret)}, headers=s)
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) == 10
    clock.advance(30)
    assert two_step(sc, "dev@example.com", codes[2]).status_code == 401  # the old ones are gone
    assert two_step(sc, "dev@example.com", r.json()["recovery_codes"][0]).status_code == 200
    assert _audit(sapp, "account.mfa_recovery_codes_regenerate")


def test_turning_mfa_off_needs_the_password_and_a_code_and_sends_a_notice(sc, sapp):
    s = account(sc)
    o, t, h = org(sc, s)
    secret, _ = enrol(sc, s)
    h = {"Authorization": "Bearer " + sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=s).json()["token"]}
    assert sc.post("/strata/v1/mfa/disable", json={"password": PW}, headers=s).status_code == 403
    assert sc.post("/strata/v1/mfa/disable", json={"password": "nope", "code": _code(secret)}, headers=s).status_code == 403
    r = sc.post("/strata/v1/mfa/disable", json={"password": PW, "code": _code(secret)}, headers=s)
    assert r.status_code == 200 and r.json()["enabled"] is False
    assert r.json()["notice"]["subject"] == "Two-factor authentication was turned off"
    assert sc.get(f"/v1/tenants/{o['id']}", headers=h).status_code == 401  # org tokens ended
    r = sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": PW})
    assert r.status_code == 200 and r.json()["session"]
    assert _audit(sapp, "account.mfa_disable")


def test_changing_the_password_or_email_needs_a_current_code(sc):
    s = account(sc)
    secret, _ = enrol(sc, s)
    body = {"current_password": PW, "new_password": "a whole new pw"}
    assert sc.post("/strata/v1/account/password", json=body, headers=s).status_code == 403
    r = sc.post("/strata/v1/account/password", json={**body, "code": _code(secret)}, headers=s)
    assert r.status_code == 200
    clock.advance(30)
    assert sc.post("/strata/v1/account/email", json={"email": "new@example.com", "password": "a whole new pw"},
                   headers=s).status_code == 403
    r = sc.post("/strata/v1/account/email", json={"email": "new@example.com", "password": "a whole new pw",
                                                  "code": _code(secret)}, headers=s)
    assert r.status_code == 202 and r.json()["delivery"]["link"]


def test_a_confirmation_link_doesnt_skip_the_second_factor(sc):
    """TM-ACCOUNTS-10: an email-change link and the password are one factor short of a session."""
    s = account(sc)
    secret, _ = enrol(sc, s)
    link = sc.post("/strata/v1/account/email", json={"email": "moved@example.com", "password": PW,
                                                     "code": _code(secret)}, headers=s).json()["delivery"]["link"]
    r = sc.post("/strata/v1/verify", json={"token": link.split("token=")[1], "password": PW})
    assert r.status_code == 200 and r.json()["session"] is None and r.json()["mfa_required"]
    clock.advance(30)
    assert two_step(sc, "moved@example.com", _code(secret)).status_code == 200


# ---- an organization that requires two-factor sign-in ----------------------------------------------------------

def _second_member(sapp, sc, o):
    """Another account as an owner of the same organization (as an invitation would make)."""
    from control_plane.models import Principal, StrataAccount, StrataMembership

    s2 = account(sc, "member@example.com")
    with _db(sapp) as db:
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == "member@example.com")).one()
        p = Principal(tenant_id=o["id"], kind="user", name="member", email="member@example.com", auth_source="email")
        db.add(p)
        db.flush()
        from control_plane.models import RoleBinding

        db.add(RoleBinding(tenant_id=o["id"], principal_id=p.id, scope_type="tenant", scope_id=o["id"], role="admin"))
        db.add(StrataMembership(account_id=acc.id, tenant_id=o["id"], principal_id=p.id, role="member"))
        db.commit()
    return s2


def test_require_mfa_for_members(sc, sapp):
    """TM-ACCOUNTS-11: a member without MFA can sign in but gets no org token for that org."""
    s = account(sc)
    o, _, _ = org(sc, s)
    run(sapp, 5)
    s2 = _second_member(sapp, sc, o)
    h2 = {"Authorization": "Bearer " + sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=s2).json()["token"]}
    # The owner must have it first; members can't change the setting.
    assert sc.patch(f"/strata/v1/orgs/{o['id']}/settings", json={"require_mfa": True}, headers=s).status_code == 409
    enrol(sc, s)
    assert sc.patch(f"/strata/v1/orgs/{o['id']}/settings", json={"require_mfa": True}, headers=s2).status_code == 403
    r = sc.patch(f"/strata/v1/orgs/{o['id']}/settings", json={"require_mfa": True}, headers=s)
    assert r.status_code == 200 and r.json()["require_mfa"]
    # The member's existing org token ended; a new one is refused, with a clear reason.
    assert sc.get(f"/v1/tenants/{o['id']}", headers=h2).status_code == 401
    r = sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=s2)
    assert r.status_code == 403 and r.json()["error"]["details"]["mfa_enrollment_required"]
    me = sc.get("/strata/v1/me", headers=s2).json()
    assert me["organizations"][0]["mfa_blocked"] and me["organizations"][0]["require_mfa"]
    # Once they turn it on, it works.
    secret2, _ = enrol(sc, s2)
    assert sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=s2).status_code == 200
    assert sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=s).status_code == 200
    assert _audit(sapp, "org.require_mfa")


def test_agent_tokens_and_mcp_respect_require_mfa(sc, sapp, project):
    """TM-ACCOUNTS-11: no agent token is made for, and no MCP call runs for, a person without MFA
    in an organization that requires it (even with a credential from before the rule)."""
    from control_plane.api.tenancy import _token_for
    from control_plane.models import Principal, StrataMembership

    p = project
    a = sc.post(f"/strata/v1/projects/{p['pid']}/agents", json={"name": "bot"}, headers=p["h"]).json()
    mcp = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert sc.post(f"{p['base']}/mcp", json=mcp, headers={"Authorization": f"Bearer {a['token']}"}).status_code == 200
    s = {"Authorization": "Bearer " + sc.post("/strata/v1/signin", json={"email": "dev@example.com",
                                                                        "password": PW}).json()["session"]}
    secret, _ = enrol(sc, s)
    org_id = sc.get("/strata/v1/me", headers=s).json()["organizations"][0]["id"]
    assert sc.patch(f"/strata/v1/orgs/{org_id}/settings", json={"require_mfa": True}, headers=s).status_code == 200
    # With MFA on, the agent keeps working; with it off again, it stops.
    assert sc.post(f"{p['base']}/mcp", json=mcp, headers={"Authorization": f"Bearer {a['token']}"}).status_code == 200
    with _db(sapp) as db:  # a long-lived credential the person made before
        m = db.scalars(select(StrataMembership).where(StrataMembership.tenant_id == org_id)).one()
        cli = _token_for(db, db.get(Principal, m.principal_id), "cli")
        db.commit()
    assert sc.post("/strata/v1/mfa/disable", json={"password": PW, "code": _code(secret)}, headers=s).status_code == 200
    r = sc.post(f"{p['base']}/mcp", json=mcp, headers={"Authorization": f"Bearer {a['token']}"})
    assert r.status_code == 401 and "two-factor" in r.json()["error_description"]
    r = sc.post(f"/strata/v1/projects/{p['pid']}/agents", json={"name": "bot2"}, headers={"Authorization": f"Bearer {cli}"})
    assert r.status_code == 403 and r.json()["error"]["details"]["mfa_enrollment_required"]


# ---- project end users ---------------------------------------------------------------------------------------

def _user(sc, p, email="mfa@example.com", password="secret123"):
    r = sc.post(f"{p['base']}/auth/v1/signup", json={"email": email, "password": password}, headers=p["anon"])
    assert r.status_code == 200, r.text
    return r.json()


def _h(p, s):
    return {**p["anon"], "Authorization": f"Bearer {s['access_token']}"}


def _now_code(secret):
    return mfa.totp(secret, time.time())


def _enroll_and_verify(sc, p, s):
    e = sc.post(f"{p['base']}/auth/v1/factors", json={"factor_type": "totp", "friendly_name": "phone"}, headers=_h(p, s))
    assert e.status_code == 200, e.text
    e = e.json()
    ch = sc.post(f"{p['base']}/auth/v1/factors/{e['id']}/challenge", headers=_h(p, s)).json()
    r = sc.post(f"{p['base']}/auth/v1/factors/{e['id']}/verify",
                json={"challenge_id": ch["id"], "code": _now_code(e["totp"]["secret"])}, headers=_h(p, s))
    assert r.status_code == 200, r.text
    return e, r.json()


@needs_pg
def test_end_user_totp_gives_aal2_and_policies_can_require_it(sc, project):
    p = project
    s = _user(sc, p)
    assert tokens.unverified_claims(s["access_token"])["aal"] == "aal1"
    e, s2 = _enroll_and_verify(sc, p, s)
    assert e["totp"]["qr_code"].startswith("data:image/svg+xml") and e["totp"]["uri"].startswith("otpauth://totp/")
    claims = tokens.unverified_claims(s2["access_token"])
    assert claims["aal"] == "aal2" and [m["method"] for m in claims["amr"]] == ["password", "totp"]
    u = sc.get(f"{p['base']}/auth/v1/user", headers=_h(p, s2)).json()
    assert u["aal"] == "aal2" and [f["status"] for f in u["factors"]] == ["verified"]
    sql(sc, p, "create table secrets_t (id int primary key, owner uuid default auth.uid()); "
               "alter table secrets_t enable row level security; "
               "create policy own_aal2 on secrets_t for all using (owner = auth.uid() and auth.aal() = 'aal2') "
               "with check (owner = auth.uid() and auth.aal() = 'aal2')")
    assert sc.post(f"{p['base']}/rest/v1/secrets_t", json={"id": 1}, headers=_h(p, s)).status_code == 403
    assert sc.post(f"{p['base']}/rest/v1/secrets_t", json={"id": 1}, headers=_h(p, s2)).status_code == 201
    assert sc.get(f"{p['base']}/rest/v1/secrets_t", headers=_h(p, s)).json() == []
    assert len(sc.get(f"{p['base']}/rest/v1/secrets_t", headers=_h(p, s2)).json()) == 1
    # A refresh keeps the level: aal2 stays aal2, aal1 stays aal1 (TM-ACCOUNTS-10).
    r2 = sc.post(f"{p['base']}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": s2["refresh_token"]},
                 headers=p["anon"]).json()
    assert tokens.unverified_claims(r2["access_token"])["aal"] == "aal2"
    r1 = sc.post(f"{p['base']}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": s["refresh_token"]},
                 headers=p["anon"]).json()
    assert tokens.unverified_claims(r1["access_token"])["aal"] == "aal1"
    # The admin list shows it.
    users = sc.get(f"{p['base']}/auth/v1/admin/users", headers=p["service"]).json()["users"]
    assert users[0]["mfa_enabled"] and users[0]["email_confirmed_at"]


@needs_pg
def test_end_user_codes_are_single_use_and_guessing_locks_the_factor(sc, project):
    p = project
    s = _user(sc, p)
    e, s2 = _enroll_and_verify(sc, p, s)
    fid, secret = e["id"], e["totp"]["secret"]
    ch = sc.post(f"{p['base']}/auth/v1/factors/{fid}/challenge", headers=_h(p, s)).json()
    # The code that verified the factor is spent (TM-ACCOUNTS-6).
    r = sc.post(f"{p['base']}/auth/v1/factors/{fid}/verify", json={"challenge_id": ch["id"], "code": _now_code(secret)},
                headers=_h(p, s))
    assert r.status_code == 401
    wrong = "000000" if _now_code(secret) != "000000" else "111111"
    for _ in range(9):
        assert sc.post(f"{p['base']}/auth/v1/factors/{fid}/verify", json={"challenge_id": ch["id"], "code": wrong},
                       headers=_h(p, s)).status_code == 401
    r = sc.post(f"{p['base']}/auth/v1/factors/{fid}/verify", json={"challenge_id": ch["id"], "code": wrong},
                headers=_h(p, s))
    assert r.status_code == 429  # the tenth locked it (TM-ACCOUNTS-7)


@needs_pg
def test_an_aal1_session_cannot_add_or_remove_factors_once_one_is_verified(sc, project):
    """TM-ACCOUNTS-10: with only the password, a thief could add their own phone (and reach aal2)
    or strip the user's factor."""
    p = project
    s = _user(sc, p)
    e, s2 = _enroll_and_verify(sc, p, s)
    r = sc.post(f"{p['base']}/auth/v1/factors", json={"factor_type": "totp", "friendly_name": "thief"}, headers=_h(p, s))
    assert r.status_code == 403 and r.json()["error"]["code"] == "insufficient_aal"
    r = sc.delete(f"{p['base']}/auth/v1/factors/{e['id']}", headers=_h(p, s))
    assert r.status_code == 403 and r.json()["error"]["code"] == "insufficient_aal"
    assert sc.delete(f"{p['base']}/auth/v1/factors/{e['id']}", headers=_h(p, s2)).status_code == 200
    # With no verified factor left, a refresh comes back at aal1.
    r = sc.post(f"{p['base']}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": s2["refresh_token"]},
                headers=p["anon"]).json()
    assert tokens.unverified_claims(r["access_token"])["aal"] == "aal1"


@needs_pg
def test_end_user_secrets_are_encrypted_and_auth_aal_is_hardened(sc, project):
    p = project
    s = _user(sc, p)
    e = sc.post(f"{p['base']}/auth/v1/factors", json={"factor_type": "totp"}, headers=_h(p, s)).json()
    rows = sql(sc, p, "select secret_enc from auth.mfa_factors")["rows"]
    assert rows and e["totp"]["secret"] not in json.dumps(rows)
    f = sql(sc, p, "select p.prosecdef, p.proconfig::text from pg_proc p join pg_namespace n on n.oid = p.pronamespace "
                   "where n.nspname = 'auth' and p.proname = 'aal'")["rows"][0]
    vals = list(f.values()) if isinstance(f, dict) else list(f)
    assert vals[0] is False and "search_path=pg_catalog, pg_temp" in vals[1]
    owner = sql(sc, p, "select current_user")["rows"][0]
    owner = (list(owner.values()) if isinstance(owner, dict) else list(owner))[0]
    for t in ("auth.mfa_factors", "auth.mfa_challenges", "auth.email_tokens"):
        r = sql(sc, p, f"select has_table_privilege('{owner}_readonly', '{t}', 'SELECT'), "
                       f"has_table_privilege('{owner}_anon', '{t}', 'SELECT'), "
                       f"has_table_privilege('{owner}_authenticated', '{t}', 'SELECT')")["rows"][0]
        assert not any(r.values() if isinstance(r, dict) else r), t
