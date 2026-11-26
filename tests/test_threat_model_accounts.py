"""Threat-model findings for Strata accounts and data-plane logs (TM-ACCOUNTS-1..5, TM-SANDBOX-5/6):
each test reproduces the finding and checks the fix."""
import dataclasses
import threading

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from tests.conftest import DATABASE_URL
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401
from tests.test_strata_obs import flush, stored_logs


@pytest.fixture
def mailbox(monkeypatch):
    sent = []
    import control_plane.mail as mail

    monkeypatch.setattr(mail, "send", lambda settings, msg: sent.append(msg))
    return sent


def _client(settings, **kw):
    return TestClient(create_app(dataclasses.replace(settings, **kw)))


@pytest.fixture
def mailing(settings, mailbox):
    """A mail relay and a configured public address, no show-links (production)."""
    with _client(settings, smtp_host="smtp.internal", public_url="https://strata.example",
                 strata_show_links=False) as c:
        yield c


def _link(msg) -> str:
    return [w for w in msg.get_content().split() if "/dashboard/verify?token=" in w][0]


def _token(link: str) -> str:
    return link.split("token=")[1]


def _signin(c, email, password):
    return c.post("/strata/v1/signin", json={"email": email, "password": password})


def _account_row(c, email):
    from control_plane.models import StrataAccount

    with c.app.state.platform.sessions() as db:
        return db.scalars(select(StrataAccount).where(StrataAccount.email == email)).one()


# ---- TM-ACCOUNTS-1: emailed links come from CP_PUBLIC_URL, never from the Host header -------------------

def test_emailed_link_ignores_the_host_header(mailing, mailbox):
    r = mailing.post("/strata/v1/signup", json={"email": "victim@example.com", "password": "attacker-pw-1"},
                     headers={"Host": "evil.example"})
    assert r.status_code == 202
    assert _link(mailbox[-1]).startswith("https://strata.example/dashboard/verify?token=")


def test_with_a_relay_but_no_public_url_nothing_is_mailed(settings, mailbox, caplog):
    with _client(settings, smtp_host="smtp.internal", public_url="", strata_show_links=False) as c:
        r = c.post("/strata/v1/signup", json={"email": "victim@example.com", "password": "attacker-pw-1"},
                   headers={"Host": "evil.example"})
        assert r.status_code == 202 and "delivery" not in r.json()
    assert mailbox == []  # fail closed: no link built from the Host header
    assert any("CP_PUBLIC_URL" in rec.getMessage() for rec in caplog.records)


def test_show_links_mode_uses_the_requests_own_origin(sc):
    r = sc.post("/strata/v1/signup", json={"email": "demo@example.com", "password": "pw-long-enough"})
    assert r.json()["delivery"]["link"].startswith("http://testserver/dashboard/verify?token=")


# ---- TM-ACCOUNTS-2: a repeat sign-up never changes a pending account's password -------------------------

def test_repeat_signup_cannot_replace_the_password_alices_link_confirms(mailing, mailbox):
    mailing.post("/strata/v1/signup", json={"email": "alice@example.com", "password": "alice-real-pw"})
    alices = _link(mailbox[-1])
    r = mailing.post("/strata/v1/signup", json={"email": "alice@example.com", "password": "mallory-pw-9"})
    assert r.status_code == 202 and "delivery" not in r.json()
    assert mailing.post("/strata/v1/verify", json={"token": _token(alices), "password": "alice-real-pw"}).status_code == 200
    assert _signin(mailing, "alice@example.com", "mallory-pw-9").status_code == 401
    assert _signin(mailing, "alice@example.com", "alice-real-pw").status_code == 200


def test_a_repeat_signup_with_the_same_password_resends_and_both_links_work(sc):
    r1 = sc.post("/strata/v1/signup", json={"email": "two@example.com", "password": "pw-long-enough"}).json()
    r2 = sc.post("/strata/v1/signup", json={"email": "two@example.com", "password": "pw-long-enough"}).json()
    assert r2["delivery"]["link"] != r1["delivery"]["link"]
    assert sc.post("/strata/v1/verify", json={"token": _token(r1["delivery"]["link"]),
                                              "password": "pw-long-enough"}).status_code == 200


def test_an_abandoned_signup_doesnt_fix_the_password_for_good(mailing, mailbox):
    """A pre-registration whose links have all expired doesn't decide the password of the address's
    owner signing up later (the link they get confirms their own password)."""
    mailing.post("/strata/v1/signup", json={"email": "bob@example.com", "password": "mallory-pw-9"})
    clock.advance(11 * 60)
    mailing.post("/strata/v1/signup", json={"email": "bob@example.com", "password": "bob-real-pw"})
    assert mailing.post("/strata/v1/verify", json={"token": _token(_link(mailbox[-1])),
                                                   "password": "bob-real-pw"}).status_code == 200
    assert _signin(mailing, "bob@example.com", "mallory-pw-9").status_code == 401
    assert _signin(mailing, "bob@example.com", "bob-real-pw").status_code == 200
    # The first (expired) link stays dead.
    assert mailing.post("/strata/v1/verify", json={"token": _token(_link(mailbox[0])),
                                                   "password": "mallory-pw-9"}).status_code == 422


def test_a_link_signs_in_once_even_when_used_twice_at_once(sc, sapp):
    from control_plane.strata import accounts

    r = sc.post("/strata/v1/signup", json={"email": "race@example.com", "password": "pw-long-enough"}).json()
    tok = _token(r["delivery"]["link"])
    # Two requests that both read the token as unused: only the first one's claim succeeds.
    with sapp.state.platform.sessions() as db1, sapp.state.platform.sessions() as db2:
        assert accounts._claim_link(db1, tok) is not None
        db1.commit()
        assert accounts._claim_link(db2, tok) is None


# ---- TM-ACCOUNTS-3: the failure count is atomic --------------------------------------------------------

def test_failed_signins_are_counted_by_one_atomic_update(sc):
    """Each failure is `failed_signins = failed_signins + 1` in the database, not a stale Python
    value written back: an increment made by another request in between is kept."""
    account(sc, "atom@example.com")
    from control_plane.models import StrataAccount
    from control_plane.strata import accounts

    with sc.app.state.platform.sessions() as db:
        stale = db.scalars(select(StrataAccount).where(StrataAccount.email == "atom@example.com")).one()
        # Another request's failures land after this one read the row.
        with sc.app.state.platform.sessions() as other:
            for _ in range(accounts.LOCK_AFTER - 1):
                accounts._record_failure(other, stale.id)
        assert stale.failed_signins == 0  # the stale copy
        accounts._record_failure(db, stale.id)
    acc = _account_row(sc, "atom@example.com")
    assert acc.locked_until is not None and acc.failed_signins == 0


@pytest.mark.skipif(not DATABASE_URL, reason="needs a Postgres control-plane store (CP_TEST_DATABASE_URL)")
def test_parallel_wrong_passwords_cannot_exceed_the_lockout(sc):
    account(sc, "par@example.com", "right-password")
    codes, lock = [], threading.Lock()

    def one():
        r = _signin(sc, "par@example.com", "wrong-guess")
        with lock:
            codes.append(r.status_code)

    ts = [threading.Thread(target=one) for _ in range(40)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert set(codes) == {401}
    acc = _account_row(sc, "par@example.com")
    assert acc.locked_until is not None and acc.locked_until > clock.now()
    assert _signin(sc, "par@example.com", "right-password").status_code == 401  # locked


# ---- TM-ACCOUNTS-4: no reply tells whether an address has an account ----------------------------------

def test_a_locked_account_replies_like_an_unknown_one(sc):
    account(sc, "exists@example.com")

    def last(email):
        for _ in range(11):
            r = _signin(sc, email, "wrong-wrong")
        return r.status_code, {k: v for k, v in r.json()["error"].items() if k != "request_id"}, \
            r.headers.get("retry-after")

    assert last("exists@example.com") == last("nobody@example.com")
    # Locked: even the right password gets the same reply, until the lock ends.
    assert _signin(sc, "exists@example.com", "correct horse").status_code == 401
    clock.advance(16 * 60)
    assert _signin(sc, "exists@example.com", "correct horse").status_code == 200


def test_the_link_quota_replies_202_like_a_verified_address(mailing, mailbox):
    mailing.post("/strata/v1/signup", json={"email": "conf@example.com", "password": "pw-long-enough"})
    mailing.post("/strata/v1/verify", json={"token": _token(_link(mailbox[-1])), "password": "pw-long-enough"})

    def sixth(email):
        return [mailing.post("/strata/v1/signup", json={"email": email, "password": "pw-long-enough"})
                for _ in range(6)][-1]

    a, b = sixth("conf@example.com"), sixth("unconf@example.com")
    assert a.status_code == b.status_code == 202 and a.json() == b.json()
    assert sum(m["To"] == "unconf@example.com" for m in mailbox) == 5  # nothing sent over the quota


def test_delivery_is_only_in_the_reply_in_show_links_mode(settings, mailbox, monkeypatch):
    from control_plane.mail import MailError

    with _client(settings, strata_show_links=False) as c:  # no relay, no show-links
        c.post("/strata/v1/signup", json={"email": "seed@example.com", "password": "pw-long-enough"})
        r = c.post("/strata/v1/signup", json={"email": "fresh@example.com", "password": "pw-long-enough"})
        assert "delivery" not in r.json()
    import control_plane.mail as mail

    def broken(settings, msg):
        raise MailError("relay down")

    monkeypatch.setattr(mail, "send", broken)
    with _client(settings, smtp_host="smtp.internal", public_url="https://strata.example",
                 strata_show_links=False) as c:
        r = c.post("/strata/v1/signup", json={"email": "fresh@example.com", "password": "pw-long-enough"})
        assert r.status_code == 202 and "delivery" not in r.json()


# ---- TM-ACCOUNTS-5: signing out ends the dashboard's org tokens ------------------------------------------

def test_signout_revokes_the_org_tokens(sc):
    s = account(sc, "out@example.com")
    o, _, cp = org(sc, s)
    assert sc.get("/v1/projects", headers=cp).status_code == 200
    assert sc.post("/strata/v1/signout", headers=s).status_code == 204
    assert sc.get("/v1/projects", headers=cp).status_code == 401


# ---- verify-link login CSRF (dashboard) ---------------------------------------------------------------

def test_the_dashboard_asks_before_a_verify_link_switches_accounts():
    from pathlib import Path

    js = (Path(__file__).parent.parent / "control_plane/strata/static/app.js").read_text()
    body = js[js.index("async function rVerify"):js.index("async function rHome")]
    assert "confirmBox(" in body and body.index("confirmBox(") < body.index("'/strata/v1/verify'")


# ---- TM-SANDBOX-5: secrets and row values stay out of the logs -----------------------------------------

def test_jwts_are_redacted():
    from control_plane.observability import redact
    from control_plane.strata.tokens import sign

    jwt = sign({"role": "service_role", "ref": "prj_x"}, "s3cret")
    assert jwt not in redact(f"GET /p/prj_x/rest/v1/{jwt} -> 404: table public.{jwt} not found")


@pytest.mark.parametrize("pg, keep", [
    ('invalid input syntax for type integer: "sk_live_SECRETVALUE123"', "22P02"),
    ('duplicate key value violates unique constraint "notes_pkey"', "23505"),
    ('null value in column "body" of relation "notes" violates not-null constraint', "23502"),
    ('value "99999999999" is out of range for type integer', "22003"),
    ('malformed array literal: "secret-ish"', "22P02"),
])
def test_value_echoing_postgres_errors_are_logged_generically(pg, keep):
    from control_plane.strata.obs import log_error

    out = log_error(pg)
    assert keep in out and "SECRET" not in out and "secret-ish" not in out and "99999999999" not in out


@pytest.mark.parametrize("msg", ["invalid API key", "table public.x not found", "no API key"])
def test_useful_errors_are_kept(msg):
    from control_plane.strata.obs import log_error

    assert log_error(msg) == msg


@needs_pg
def test_row_values_and_keys_dont_reach_the_project_logs(sc, sapp, project):
    import json

    p, b = project, project["base"]
    sql(sc, p, "create table notes (id int primary key, body text)")
    sc.post(f"{b}/rest/v1/notes", json={"id": "sk_live_SECRETVALUE123"}, headers=p["service"])
    sc.get(f"{b}/rest/v1/{p['api']['service_role_key']}", headers=p["anon"])
    flush(sapp)
    everything = json.dumps(stored_logs(sapp, p["pid"]), default=str)
    assert "SECRETVALUE123" not in everything and p["api"]["service_role_key"] not in everything
    assert "22P02" in everything


# ---- TM-SANDBOX-6: unauthenticated log forging and buffer flooding ---------------------------------------

def test_control_characters_in_paths_are_stripped():
    from control_plane.strata import obs

    r = obs.Recorder()
    r.observe("prj_" + "0" * 20, "rest", "GET", "/p/x/rest/v1/a\n2026-11-26T00:00:00Z error\r\x1b[31m", 401, 1.0)
    path = r.buf[-1]["path"]
    assert not any(ord(ch) < 32 or ord(ch) == 127 for ch in path)


def test_requests_refused_before_authentication_are_marked():
    from control_plane.strata import obs

    r = obs.Recorder()
    r.observe("prj_" + "0" * 20, "rest", "GET", "/p/x/rest/v1/a", 401, 1.0, {"error": "no API key"})
    r.observe("prj_" + "0" * 20, "rest", "GET", "/p/x/rest/v1/a", 200, 1.0, {"role": "anon"})
    assert [e["role"] for e in r.buf] == ["unauthenticated", "anon"]


def test_one_project_cannot_evict_another_projects_entries():
    from control_plane.strata import obs

    r = obs.Recorder()
    victim, noisy = "prj_" + "1" * 20, "prj_" + "2" * 20
    for _ in range(5):
        r.observe(victim, "rest", "GET", "/p/v/rest/v1/t", 200, 1.0, {"role": "anon"})
    for _ in range(obs.MAX_BUFFER * 2):
        r.observe(noisy, "rest", "GET", "/p/n/rest/v1/t", 200, 1.0, {"role": "anon"})
    assert sum(e["project_id"] == victim for e in r.buf) == 5
    # ... and the victim still has room for new entries.
    r.observe(victim, "rest", "GET", "/p/v/rest/v1/t", 200, 1.0, {"role": "anon"})
    assert sum(e["project_id"] == victim for e in r.buf) == 6


def test_an_unauthenticated_flood_across_made_up_projects_is_capped():
    from control_plane.strata import obs

    r = obs.Recorder()
    for i in range(obs.MAX_BUFFER * 2):
        r.observe(f"prj_{i:020x}", "rest", "GET", "/p/x/rest/v1/t", 401, 1.0)
    assert len(r.buf) <= obs.MAX_UNAUTHENTICATED
    victim = "prj_" + "f" * 20
    r.observe(victim, "rest", "GET", "/p/v/rest/v1/t", 200, 1.0, {"role": "anon"})
    assert r.buf[-1]["project_id"] == victim
