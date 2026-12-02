"""A forgotten password for a Strata console account: POST /strata/v1/password/forgot and
POST /strata/v1/password/reset (TM-ACCOUNTS-16).

  * forgot answers the same 202 for every address (unknown, unconfirmed, without a password,
    locked, real) and over its quotas, and sends a link only to a confirmed account with a
    password (a notice, no link, to one made with Google or GitHub);
  * a link is random, stored only as a hash, single-use, good for 30 minutes, bound to the
    account's email and password hash, and voided by a newer one;
  * reset needs the second factor when two-factor sign-in is on (without one the link stays
    usable), counts wrong codes in the lockout, is refused while the account is locked, and
    signs the account out everywhere, clears the lockout, audits and sends a notice."""
import dataclasses
import json
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from control_plane.strata import accounts, mfa
from tests.test_strata import account, org, sapp, sc  # noqa: F401

PW = "correct horse"
NEW = "a brand new passphrase"


@pytest.fixture
def mailbox(monkeypatch):
    sent = []
    import control_plane.mail as mail

    monkeypatch.setattr(mail, "send", lambda settings, msg: sent.append(msg))
    return sent


@pytest.fixture
def mailing(settings, mailbox):
    """A mail relay and a public address, no show-links: production."""
    with TestClient(create_app(dataclasses.replace(settings, smtp_host="smtp.internal",
                                                   public_url="https://strata.example",
                                                   strata_show_links=False))) as c:
        yield c


def _to(mailbox, addr, subject=None):
    return [m for m in mailbox if m["To"] == addr and (subject is None or m["Subject"] == subject)]


def _resets(mailbox, addr):
    return _to(mailbox, addr, "Reset your Strata password")


def _confirm_token(msg) -> str:
    return re.search(r"/dashboard/verify\?token=([A-Za-z0-9_\-]+)", msg.get_content()).group(1)


def _reset_token(msg) -> str:
    return re.search(r"/dashboard/reset-password\?token=([A-Za-z0-9_\-]+)", msg.get_content()).group(1)


def _confirmed(c, mailbox, email, password=PW) -> dict:
    c.post("/strata/v1/signup", json={"email": email, "password": password})
    r = c.post("/strata/v1/verify", json={"token": _confirm_token(_to(mailbox, email)[-1]), "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['session']}"}


def _forgot(c, email):
    return c.post("/strata/v1/password/forgot", json={"email": email})


def _link(c, mailbox, email) -> str:
    assert _forgot(c, email).status_code == 202
    return _reset_token(_resets(mailbox, email)[-1])


def _reset(c, token, password=NEW, code=None):
    body = {"token": token, "password": password}
    if code is not None:
        body["code"] = code
    return c.post("/strata/v1/password/reset", json=body)


def _signin(c, email, password):
    return c.post("/strata/v1/signin", json={"email": email, "password": password})


def _row(c, email):
    from control_plane.models import StrataAccount

    with c.app.state.platform.sessions() as db:
        return db.scalars(select(StrataAccount).where(StrataAccount.email == email)).one()


def _provider_account(c, email, marker="google$"):
    from control_plane.models import StrataAccount

    with c.app.state.platform.sessions() as db:
        db.add(StrataAccount(email=email, password_hash=marker, verified_at=clock.now()))
        db.commit()


def _audit(c, action):
    from control_plane.authz import AuditEvent

    with c.app.state.platform.sessions() as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.action == action)))


def _enrol(c, s):
    e = c.post("/strata/v1/mfa/totp", json={"password": PW}, headers=s).json()
    r = c.post("/strata/v1/mfa/totp/confirm", json={"code": mfa.totp(e["secret"], clock.now().timestamp())}, headers=s)
    assert r.status_code == 200, r.text
    clock.advance(30)  # the next code is for a later step
    return e["secret"], r.json()["recovery_codes"]


def _code(secret):
    return mfa.totp(secret, clock.now().timestamp())


def _strip(r):
    return r.status_code, r.json()


# ---- forgot: no account enumeration ---------------------------------------------------------------------

def test_forgot_answers_alike_for_every_kind_of_address_and_mails_only_a_real_account(mailing, mailbox):
    _confirmed(mailing, mailbox, "real@example.com")
    _confirmed(mailing, mailbox, "locked@example.com")
    for _ in range(accounts.LOCK_AFTER):
        _signin(mailing, "locked@example.com", "wrong-wrong")
    assert accounts._locked(_row(mailing, "locked@example.com"))
    mailing.post("/strata/v1/signup", json={"email": "pending@example.com", "password": PW})
    _provider_account(mailing, "google@example.com")
    before = len(mailbox)
    replies = {e: _forgot(mailing, e) for e in ("real@example.com", "nobody@example.com", "pending@example.com",
                                                "google@example.com", "locked@example.com")}
    shapes = {e: _strip(r) for e, r in replies.items()}
    assert {s[0] for s in shapes.values()} == {202}
    assert len({json.dumps(s[1], sort_keys=True) for s in shapes.values()}) == 1
    assert shapes["nobody@example.com"][1] == {
        "status": "check_your_email",
        "message": "If an account exists for that address, we've emailed a link. It expires in 30 minutes."}
    # Headers say nothing either (beyond the request ID).
    hdrs = [{k: v for k, v in r.headers.items() if k.lower() not in ("x-request-id", "content-length")}
            for r in replies.values()]
    assert all(h == hdrs[0] for h in hdrs)
    sent = mailbox[before:]
    assert len(_resets(sent, "real@example.com")) == 1
    assert len(_resets(sent, "locked@example.com")) == 1  # the owner of a paused account may want it most
    assert not _to(sent, "nobody@example.com") and not _to(sent, "pending@example.com")
    assert len(_to(sent, "google@example.com")) == 1 and not _resets(sent, "google@example.com")


def test_the_email_goes_after_the_reply(mailing, mailbox, monkeypatch):
    """The relay's latency never shows in the reply's timing: the send is a background task."""
    _confirmed(mailing, mailbox, "bg@example.com")
    queued = []
    from starlette.background import BackgroundTasks

    real = BackgroundTasks.add_task

    def spy(self, fn, *a, **kw):
        queued.append(getattr(fn, "__name__", ""))
        return real(self, fn, *a, **kw)

    monkeypatch.setattr(BackgroundTasks, "add_task", spy)
    _forgot(mailing, "bg@example.com")
    assert "deliver" in queued and _resets(mailbox, "bg@example.com")


def test_an_account_made_with_google_or_github_gets_a_notice_and_no_link(mailing, mailbox):
    _provider_account(mailing, "g@example.com", "google$")
    _provider_account(mailing, "gh@example.com", "github$")
    for email, who in (("g@example.com", "Google"), ("gh@example.com", "GitHub")):
        assert _forgot(mailing, email).status_code == 202
        (msg,) = _to(mailbox, email)
        text = msg.get_content()
        assert f"you sign in with {who}" in text and f"Continue with {who}" in text
        assert "token=" not in text and "http" not in text
    from control_plane.models import StrataEmailToken

    with mailing.app.state.platform.sessions() as db:  # nothing that could reset anything was made
        assert not db.scalars(select(StrataEmailToken).where(StrataEmailToken.purpose == accounts.RESET)).all()


def test_forgot_keeps_the_hourly_quota_per_address_and_still_answers_202(mailing, mailbox):
    _confirmed(mailing, mailbox, "q@example.com")
    _provider_account(mailing, "qg@example.com")
    clock.advance(3600)  # the sign-up's link is out of the hour
    replies = [_strip(_forgot(mailing, "q@example.com")) for _ in range(accounts.LINKS_PER_HOUR + 2)]
    replies += [_strip(_forgot(mailing, "qg@example.com")) for _ in range(accounts.LINKS_PER_HOUR + 2)]
    assert len({json.dumps(r, sort_keys=True) for r in replies}) == 1 and replies[0][0] == 202
    assert len(_resets(mailbox, "q@example.com")) == accounts.LINKS_PER_HOUR
    assert len(_to(mailbox, "qg@example.com")) == accounts.LINKS_PER_HOUR
    # The quota is shared with confirmation links, and an hour later there's room again.
    clock.advance(3601)
    _forgot(mailing, "q@example.com")
    assert len(_resets(mailbox, "q@example.com")) == accounts.LINKS_PER_HOUR + 1


def test_forgot_is_limited_per_client_address_with_the_same_202(mailing, mailbox, monkeypatch):
    monkeypatch.setattr(accounts, "FORGOT_PER_IP_HOUR", 3)
    for e in ("ip1@example.com", "ip2@example.com", "ip3@example.com", "ip4@example.com"):
        _confirmed(mailing, mailbox, e)
    replies = [_strip(_forgot(mailing, e)) for e in ("ip1@example.com", "ip2@example.com", "ip3@example.com",
                                                      "ip4@example.com")]
    assert len({json.dumps(r, sort_keys=True) for r in replies}) == 1 and replies[0][0] == 202
    assert [len(_resets(mailbox, e)) for e in ("ip1@example.com", "ip2@example.com", "ip3@example.com",
                                               "ip4@example.com")] == [1, 1, 1, 0]


def test_the_emailed_link_comes_from_the_public_url_never_the_host_header(mailing, mailbox):
    _confirmed(mailing, mailbox, "host@example.com")
    mailing.post("/strata/v1/password/forgot", json={"email": "host@example.com"}, headers={"Host": "evil.example"})
    text = _resets(mailbox, "host@example.com")[-1].get_content()
    assert "https://strata.example/dashboard/reset-password?token=" in text and "evil.example" not in text


def test_with_a_relay_but_no_public_url_nothing_is_mailed(settings, mailbox):
    with TestClient(create_app(dataclasses.replace(settings, smtp_host="smtp.internal", public_url="",
                                                   strata_show_links=False))) as c:
        c.post("/strata/v1/signup", json={"email": "np@example.com", "password": PW})
        from control_plane.models import StrataAccount

        with c.app.state.platform.sessions() as db:
            db.scalars(select(StrataAccount).where(StrataAccount.email == "np@example.com")).one().verified_at = \
                clock.now()
            db.commit()
        assert _forgot(c, "np@example.com").status_code == 202
        assert not _resets(mailbox, "np@example.com")


# ---- the link -----------------------------------------------------------------------------------------

def test_the_token_is_random_stored_only_as_a_hash_and_bound_to_the_account(mailing, mailbox):
    from control_plane.crypto import sha256
    from control_plane.models import StrataEmailToken

    _confirmed(mailing, mailbox, "h@example.com")
    tok = _link(mailing, mailbox, "h@example.com")
    assert len(tok) >= 43  # 32 random bytes, URL-safe base64
    with mailing.app.state.platform.sessions() as db:
        rows = db.scalars(select(StrataEmailToken).where(StrataEmailToken.purpose == accounts.RESET)).all()
        assert len(rows) == 1 and rows[0].token_hash == sha256(tok)
        stored = json.dumps([[str(v) for v in r.__dict__.values()] for r in rows])
        assert tok not in stored
        assert rows[0].account_id == _row(mailing, "h@example.com").id and rows[0].bound_to
        assert (rows[0].expires_at - rows[0].created_at).total_seconds() == 30 * 60


def test_a_new_request_voids_the_older_links(mailing, mailbox):
    _confirmed(mailing, mailbox, "v@example.com")
    first = _link(mailing, mailbox, "v@example.com")
    second = _link(mailing, mailbox, "v@example.com")
    r = _reset(mailing, first)
    assert r.status_code == 422 and r.json()["error"]["details"]["link_invalid"]
    assert _reset(mailing, second).status_code == 200


def test_a_link_works_once(mailing, mailbox):
    _confirmed(mailing, mailbox, "once@example.com")
    tok = _link(mailing, mailbox, "once@example.com")
    assert _reset(mailing, tok).status_code == 200
    r = _reset(mailing, tok, password="yet another passphrase")
    assert r.status_code == 422
    err = r.json()["error"]
    assert "invalid" in err["message"] and "new link" in err["next_step"].lower()
    assert _signin(mailing, "once@example.com", NEW).status_code == 200


def test_a_link_is_claimed_once_even_when_used_twice_at_once(mailing, mailbox, monkeypatch):
    """Two requests that both read the link as unused: the conditional UPDATE lets one through."""
    _confirmed(mailing, mailbox, "race@example.com")
    tok = _link(mailing, mailbox, "race@example.com")
    from control_plane.crypto import sha256
    from control_plane.models import StrataEmailToken

    real = accounts._locked

    def other_request_wins(acc):  # runs after this request read the link as unused
        with mailing.app.state.platform.sessions() as db:
            db.get(StrataEmailToken, sha256(tok)).used_at = clock.now()
            db.commit()
        return real(acc)

    monkeypatch.setattr(accounts, "_locked", other_request_wins)
    assert _reset(mailing, tok).status_code == 422
    monkeypatch.setattr(accounts, "_locked", real)
    assert _signin(mailing, "race@example.com", PW).status_code == 200
    assert _signin(mailing, "race@example.com", NEW).status_code == 401


def test_a_link_expires_after_30_minutes(mailing, mailbox):
    _confirmed(mailing, mailbox, "exp@example.com")
    tok = _link(mailing, mailbox, "exp@example.com")
    clock.advance(29 * 60)
    tok2 = _link(mailing, mailbox, "exp@example.com")  # (voids tok)
    clock.advance(30 * 60 + 1)
    r = _reset(mailing, tok2)
    assert r.status_code == 422 and r.json()["error"]["details"]["link_invalid"]
    assert _reset(mailing, tok).status_code == 422
    assert _signin(mailing, "exp@example.com", PW).status_code == 200


def test_a_link_still_works_just_before_it_expires(mailing, mailbox):
    _confirmed(mailing, mailbox, "late@example.com")
    tok = _link(mailing, mailbox, "late@example.com")
    clock.advance(29 * 60 + 50)
    assert _reset(mailing, tok).status_code == 200


def test_a_link_stops_working_once_the_email_changes(mailing, mailbox):
    s = _confirmed(mailing, mailbox, "before@example.com")
    tok = _link(mailing, mailbox, "before@example.com")
    assert mailing.post("/strata/v1/account/email", json={"email": "after@example.com", "password": PW},
                        headers=s).status_code == 202
    r = mailing.post("/strata/v1/verify", json={"token": _confirm_token(_to(mailbox, "after@example.com")[-1]),
                                                "password": PW})
    assert r.status_code == 200
    assert _reset(mailing, tok).status_code == 422
    assert _signin(mailing, "after@example.com", PW).status_code == 200


def test_a_link_stops_working_once_the_password_changes(mailing, mailbox):
    s = _confirmed(mailing, mailbox, "pwc@example.com")
    tok = _link(mailing, mailbox, "pwc@example.com")
    assert mailing.post("/strata/v1/account/password", json={"current_password": PW, "new_password": "changed it myself"},
                        headers=s).status_code == 200
    assert _reset(mailing, tok).status_code == 422
    assert _signin(mailing, "pwc@example.com", "changed it myself").status_code == 200


def test_reset_and_confirmation_links_are_not_interchangeable(mailing, mailbox):
    mailing.post("/strata/v1/signup", json={"email": "mix@example.com", "password": PW})
    confirm = _confirm_token(_to(mailbox, "mix@example.com")[-1])
    assert _reset(mailing, confirm).status_code == 422  # a sign-up link can't set a password
    assert mailing.post("/strata/v1/verify", json={"token": confirm, "password": PW}).status_code == 200
    tok = _link(mailing, mailbox, "mix@example.com")
    assert mailing.post("/strata/v1/verify", json={"token": tok, "password": PW}).status_code == 422
    assert _reset(mailing, tok).status_code == 200  # still unused


def test_the_new_password_follows_the_signup_policy_and_a_refusal_keeps_the_link(mailing, mailbox):
    _confirmed(mailing, mailbox, "pol@example.com")
    tok = _link(mailing, mailbox, "pol@example.com")
    assert _reset(mailing, tok, password="short").status_code == 422
    assert _reset(mailing, tok, password="x" * 201).status_code == 422
    assert _reset(mailing, tok).status_code == 200


# ---- reset: what happens --------------------------------------------------------------------------------

def test_reset_sets_the_password_signs_out_everywhere_and_tells_the_owner(mailing, mailbox):
    s = _confirmed(mailing, mailbox, "full@example.com")
    other = {"Authorization": "Bearer " + _signin(mailing, "full@example.com", PW).json()["session"]}
    _, _, cp = org(mailing, s)
    assert mailing.get("/v1/projects", headers=cp).status_code == 200
    tok = _link(mailing, mailbox, "full@example.com")
    r = _reset(mailing, tok)
    assert r.status_code == 200 and r.json() == {"reset": True}  # no session: sign in afterwards
    for h in (s, other):
        assert mailing.get("/strata/v1/me", headers=h).status_code == 401
    assert mailing.get("/v1/projects", headers=cp).status_code == 401  # the dashboard's org token ended
    assert _signin(mailing, "full@example.com", PW).status_code == 401
    assert _signin(mailing, "full@example.com", NEW).status_code == 200
    (notice,) = _to(mailbox, "full@example.com", "Your Strata password was changed")
    assert "signed out" in notice.get_content()
    ev = _audit(mailing, "account.password_reset")
    assert len(ev) == 1 and ev[0].resource_id == _row(mailing, "full@example.com").id
    assert _audit(mailing, "account.password_reset_requested")


def test_reset_clears_the_failed_sign_in_count(mailing, mailbox):
    _confirmed(mailing, mailbox, "count@example.com")
    for _ in range(accounts.LOCK_AFTER - 1):
        _signin(mailing, "count@example.com", "wrong-wrong")
    assert _row(mailing, "count@example.com").failed_signins == accounts.LOCK_AFTER - 1
    assert _reset(mailing, _link(mailing, mailbox, "count@example.com")).status_code == 200
    row = _row(mailing, "count@example.com")
    assert row.failed_signins == 0 and row.locked_until is None
    # A fresh count: one more wrong password doesn't lock the account.
    _signin(mailing, "count@example.com", "wrong-wrong")
    assert _signin(mailing, "count@example.com", NEW).status_code == 200


def test_a_locked_account_is_refused_and_the_link_stays_usable(mailing, mailbox):
    _confirmed(mailing, mailbox, "lock@example.com")
    tok = _link(mailing, mailbox, "lock@example.com")
    for _ in range(accounts.LOCK_AFTER):
        _signin(mailing, "lock@example.com", "wrong-wrong")
    r = _reset(mailing, tok)
    assert r.status_code == 403 and "paused" in r.json()["error"]["message"]
    clock.advance(16 * 60)
    assert _reset(mailing, tok).status_code == 200
    row = _row(mailing, "lock@example.com")
    assert row.failed_signins == 0 and row.locked_until is None
    assert _signin(mailing, "lock@example.com", NEW).status_code == 200


# ---- reset with two-factor sign-in on: a mailbox alone isn't enough ------------------------------------------

def test_with_two_factor_on_a_code_is_required_and_the_link_is_kept(mailing, mailbox):
    s = _confirmed(mailing, mailbox, "mfa@example.com")
    secret, _ = _enrol(mailing, s)
    tok = _link(mailing, mailbox, "mfa@example.com")
    r = _reset(mailing, tok)
    assert r.status_code == 403
    err = r.json()["error"]
    assert err["details"]["mfa_required"] and err["details"]["methods"] == ["totp", "recovery_code"]
    assert _row(mailing, "mfa@example.com").failed_signins == 0  # asking without a code isn't a guess
    assert _signin(mailing, "mfa@example.com", NEW).status_code == 401  # nothing changed
    r = _reset(mailing, tok, code=_code(secret))
    assert r.status_code == 200
    assert _audit(mailing, "account.password_reset")[0].details.get("second_factor") == "totp"
    # Signing in still takes both steps.
    r = _signin(mailing, "mfa@example.com", NEW)
    assert r.status_code == 200 and r.json()["mfa_required"]


def test_a_recovery_code_works_and_is_used_up(mailing, mailbox):
    s = _confirmed(mailing, mailbox, "rec@example.com")
    _, codes = _enrol(mailing, s)
    tok = _link(mailing, mailbox, "rec@example.com")
    assert _reset(mailing, tok, code=codes[0]).status_code == 200
    assert _to(mailbox, "rec@example.com", "A Strata recovery code was used")
    tok2 = _link(mailing, mailbox, "rec@example.com")
    r = _reset(mailing, tok2, password="third passphrase here", code=codes[0])
    assert r.status_code == 403 and r.json()["error"]["details"]["mfa_required"]  # used up
    assert _reset(mailing, tok2, password="third passphrase here", code=codes[1]).status_code == 200


def test_wrong_codes_count_toward_the_lockout_and_the_link_survives_them(mailing, mailbox):
    s = _confirmed(mailing, mailbox, "guess@example.com")
    secret, _ = _enrol(mailing, s)
    tok = _link(mailing, mailbox, "guess@example.com")
    for i in range(accounts.LOCK_AFTER):
        r = _reset(mailing, tok, code="000000" if _code(secret) != "000000" else "111111")
        assert r.status_code == 403 and r.json()["error"]["details"]["mfa_required"]
    assert accounts._locked(_row(mailing, "guess@example.com"))
    assert len(_audit(mailing, "account.mfa_failed")) == accounts.LOCK_AFTER
    # Locked: even the right code is refused, and the link isn't used up.
    r = _reset(mailing, tok, code=_code(secret))
    assert r.status_code == 403 and "paused" in r.json()["error"]["message"]
    clock.advance(16 * 60)
    assert _reset(mailing, tok, code=_code(secret)).status_code == 200


# ---- show-links mode (demos, staging's captured mail) and the dashboard -------------------------------------

def test_show_links_mode_returns_the_link_for_the_dashboard(sc):
    account(sc, "demo@example.com")
    r = sc.post("/strata/v1/password/forgot", json={"email": "demo@example.com"})
    assert r.status_code == 202 and "/dashboard/reset-password?token=" in r.json()["delivery"]["link"]
    tok = r.json()["delivery"]["link"].split("token=")[1]
    r = sc.post("/strata/v1/password/reset", json={"token": tok, "password": NEW})
    assert r.status_code == 200 and r.json()["notice"]["subject"] == "Your Strata password was changed"
    assert sc.post("/strata/v1/signin", json={"email": "demo@example.com", "password": NEW}).status_code == 200


def test_the_dashboard_serves_the_forgot_and_reset_pages(sc):
    from pathlib import Path

    for path in ("/dashboard/forgot-password", "/dashboard/reset-password"):
        r = sc.get(path)
        assert r.status_code == 200 and 'id="app"' in r.text
    js = (Path(__file__).parent.parent / "control_plane/strata/static/app.js").read_text()
    assert "/^\\/dashboard\\/forgot-password\\/?$/" in js and "/^\\/dashboard\\/reset-password\\/?$/" in js
    assert "'/strata/v1/password/forgot'" in js and "'/strata/v1/password/reset'" in js
    assert "href: '/dashboard/forgot-password'" in js
    # The token leaves the address bar as soon as the page opens (history, screenshots, shoulders).
    body = js[js.index("async function rResetPassword"):]
    assert body.index("history.replaceState") < body.index("'/strata/v1/password/reset'")
