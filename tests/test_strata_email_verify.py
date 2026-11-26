"""Email verification: console sign-up confirmed with the password (the pending sign-up race),
email change, resend; and project end users' "Confirm email" (unconfirmed users get no tokens,
sign-up reveals nothing, links go only to allowed origins). TM-ACCOUNTS-12..15."""
import dataclasses
import hashlib
import json
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401


@pytest.fixture
def mailbox(monkeypatch):
    sent = []
    import control_plane.mail as mail

    monkeypatch.setattr(mail, "send", lambda settings, msg: sent.append(msg))
    return sent


@pytest.fixture
def mailing(settings, mailbox):
    with TestClient(create_app(dataclasses.replace(settings, smtp_host="smtp.internal", public_url="https://strata.example",
                                                   strata_show_links=False))) as c:
        yield c


def _token(msg) -> str:
    return re.search(r"token=([A-Za-z0-9_\-]+)", msg.get_content()).group(1)


def _to(mailbox, addr):
    return [m for m in mailbox if m["To"] == addr]


# ---- console: the pending sign-up race (TM-ACCOUNTS-12) -------------------------------------------------

def test_the_owner_of_an_address_cannot_confirm_a_strangers_pending_signup(mailing, mailbox):
    """Mallory signs up with Alice's address first. Alice signs up too (nothing changes while
    Mallory's link is live) and opens the only link she got: it asks for the password, and hers
    isn't the one it confirms, so Mallory's sign-up is never confirmed."""
    mailing.post("/strata/v1/signup", json={"email": "alice@example.com", "password": "mallory-pw-9"})
    mallorys = _token(mailbox[-1])
    mailing.post("/strata/v1/signup", json={"email": "alice@example.com", "password": "alice-real-pw"})
    assert len(_to(mailbox, "alice@example.com")) == 1
    r = mailing.post("/strata/v1/verify", json={"token": mallorys, "password": "alice-real-pw"})
    assert r.status_code == 403 and r.json()["error"]["details"]["password_required"]
    assert mailing.post("/strata/v1/signin", json={"email": "alice@example.com", "password": "mallory-pw-9"}
                        ).status_code == 403  # still unconfirmed: no session for Mallory
    # Once that link expires, Alice signs up with her own password and confirms it.
    clock.advance(11 * 60)
    mailing.post("/strata/v1/signup", json={"email": "alice@example.com", "password": "alice-real-pw"})
    r = mailing.post("/strata/v1/verify", json={"token": _token(mailbox[-1]), "password": "alice-real-pw"})
    assert r.status_code == 200 and r.json()["session"]
    assert mailing.post("/strata/v1/signin", json={"email": "alice@example.com", "password": "mallory-pw-9"}
                        ).status_code == 401


def test_a_wrong_password_leaves_the_link_unused_and_counts_in_the_lockout(sc, sapp):
    from control_plane.models import StrataAccount

    link = sc.post("/strata/v1/signup", json={"email": "v@example.com", "password": "pw-long-enough"}).json()
    tok = link["delivery"]["link"].split("token=")[1]
    assert sc.post("/strata/v1/verify", json={"token": tok, "password": "guess-one"}).status_code == 403
    with sapp.state.platform.sessions() as db:
        assert db.scalars(select(StrataAccount).where(StrataAccount.email == "v@example.com")).one().failed_signins == 1
    assert sc.post("/strata/v1/verify", json={"token": tok, "password": "pw-long-enough"}).status_code == 200


def test_resend_answers_alike_for_every_address_and_keeps_the_quota(mailing, mailbox):
    """TM-ACCOUNTS-15: the same 202 for a pending, a confirmed and an unknown address."""
    mailing.post("/strata/v1/signup", json={"email": "done@example.com", "password": "pw-long-enough"})
    mailing.post("/strata/v1/verify", json={"token": _token(mailbox[-1]), "password": "pw-long-enough"})
    mailing.post("/strata/v1/signup", json={"email": "wait@example.com", "password": "pw-long-enough"})
    replies = [mailing.post("/strata/v1/signup/resend", json={"email": e})
               for e in ("done@example.com", "wait@example.com", "nobody@example.com")]
    assert {r.status_code for r in replies} == {202} and len({json.dumps(r.json()) for r in replies}) == 1
    assert len(_to(mailbox, "wait@example.com")) == 2 and len(_to(mailbox, "nobody@example.com")) == 0
    for _ in range(6):
        mailing.post("/strata/v1/signup/resend", json={"email": "wait@example.com"})
    assert len(_to(mailbox, "wait@example.com")) == 5  # the per-address hourly quota


# ---- console: changing the email ----------------------------------------------------------------------------

def test_email_change_is_confirmed_at_the_new_address_and_the_old_one_is_told(mailing, mailbox, settings):
    from control_plane.authz import AuditEvent

    mailing.post("/strata/v1/signup", json={"email": "old@example.com", "password": "pw-long-enough"})
    s = {"Authorization": "Bearer " + mailing.post("/strata/v1/verify", json={
        "token": _token(mailbox[-1]), "password": "pw-long-enough"}).json()["session"]}
    assert mailing.post("/strata/v1/account/email", json={"email": "new@example.com", "password": "wrong"},
                        headers=s).status_code == 403
    r = mailing.post("/strata/v1/account/email", json={"email": "new@example.com", "password": "pw-long-enough"},
                     headers=s)
    assert r.status_code == 202 and "delivery" not in r.json()
    link = _to(mailbox, "new@example.com")[-1]
    assert "/dashboard/verify?token=" in link.get_content()
    assert any("change" in m["Subject"] for m in _to(mailbox, "old@example.com"))
    # Nothing changes until the link is opened, with the password.
    assert mailing.post("/strata/v1/signin", json={"email": "old@example.com", "password": "pw-long-enough"}
                        ).status_code == 200
    assert mailing.post("/strata/v1/verify", json={"token": _token(link), "password": "nope"}).status_code == 403
    r = mailing.post("/strata/v1/verify", json={"token": _token(link), "password": "pw-long-enough"})
    assert r.status_code == 200 and r.json()["account"]["email"] == "new@example.com"
    assert mailing.post("/strata/v1/signin", json={"email": "old@example.com", "password": "pw-long-enough"}
                        ).status_code == 401
    assert mailing.get("/strata/v1/me", headers=s).status_code == 401  # other sessions ended
    assert any(m["Subject"] == "Your Strata email was changed" for m in _to(mailbox, "old@example.com"))
    with mailing.app.state.platform.sessions() as db:
        assert db.scalars(select(AuditEvent).where(AuditEvent.action == "account.email_change")).first()


def test_email_change_to_a_taken_address_answers_the_same_and_sends_nothing(mailing, mailbox):
    for e in ("a@example.com", "b@example.com"):
        mailing.post("/strata/v1/signup", json={"email": e, "password": "pw-long-enough"})
        r = mailing.post("/strata/v1/verify", json={"token": _token(mailbox[-1]), "password": "pw-long-enough"})
    s = {"Authorization": "Bearer " + r.json()["session"]}  # b
    before = len(mailbox)
    taken = mailing.post("/strata/v1/account/email", json={"email": "a@example.com", "password": "pw-long-enough"},
                         headers=s)
    free = mailing.post("/strata/v1/account/email", json={"email": "c@example.com", "password": "pw-long-enough"},
                        headers=s)
    assert taken.status_code == free.status_code == 202 and taken.json() == free.json()
    assert not any(m["To"] == "a@example.com" for m in mailbox[before:])


# ---- project end users: "Confirm email" ---------------------------------------------------------------------

@pytest.fixture
def cproject(sc, project):
    """A project with confirmation on (the default for a new project), a site URL and an allow-list."""
    p = project
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/auth/settings",
                 json={"confirm_email": True, "site_url": "https://app.example.com",
                       "redirect_urls": ["http://localhost:3000/", "https://preview.example.com/x"]}, headers=p["h"])
    assert r.status_code == 200 and r.json()["redirect_urls"] == ["http://localhost:3000", "https://preview.example.com"]
    return p


def test_new_projects_have_confirmation_on_and_settings_are_validated(sc, sapp):
    s = account(sc)
    o, t, h = org(sc, s)
    run(sapp, 5)
    pid = sc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "fresh"}, headers=h).json()
    pid = pid["project"]["id"] if "project" in pid else pid["operation"]["project_id"]
    st = sc.get(f"/strata/v1/projects/{pid}/auth/settings", headers=h).json()
    assert st["confirm_email"] is True and st["redirect_urls"] == []
    for bad in ({"site_url": "javascript:alert(1)"}, {"redirect_urls": ["ftp://x.example"]},
                {"redirect_urls": ["https://user:pw@x.example"]}):
        assert sc.patch(f"/strata/v1/projects/{pid}/auth/settings", json=bad, headers=h).status_code == 422


def test_projects_from_before_keep_signup_as_it_was(tmp_path):
    """Migration 0014 writes confirmation off for every project that already existed."""
    from sqlalchemy import text

    from control_plane import migrate
    from control_plane.db import make_engine

    url = f"sqlite:///{tmp_path}/m.db"
    eng = make_engine(url)
    cfg = migrate.alembic_config(url)
    from alembic import command

    with eng.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0013")
    from control_plane.models import Project, Tenant, Workspace

    def insert(conn, model, **row):
        # The given columns, and a plain value for every other required one.
        for n, c in model.__table__.columns.items():
            if n in row or c.nullable:
                continue
            d = c.default.arg if c.default is not None and not callable(c.default.arg) else None
            kind = type(c.type).__name__
            row[n] = d if d is not None else clock.now() if kind == "UTCDateTime" else \
                {"JSON": {}, "Boolean": False, "Integer": 0}.get(kind, "x")
        conn.execute(model.__table__.insert().values(**row))

    with eng.begin() as conn:
        insert(conn, Tenant, id="tnt_x", slug="x")
        insert(conn, Workspace, id="wsp_x", tenant_id="tnt_x", name="default")
        insert(conn, Project, id="prj_old", tenant_id="tnt_x", workspace_id="wsp_x", name="old")
    with eng.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")
    with eng.connect() as conn:
        assert conn.execute(text("SELECT confirm_email FROM strata_auth_settings WHERE project_id = 'prj_old'")
                            ).scalar() in (0, False)
    eng.dispose()


@needs_pg
def test_signup_with_confirmation_gives_no_tokens_until_the_link_is_used(sc, cproject):
    p = cproject
    b, anon = p["base"], p["anon"]
    r = sc.post(f"{b}/auth/v1/signup", json={"email": "eu@example.com", "password": "secret123"}, headers=anon)
    assert r.status_code == 200 and r.json()["session"] is None and r.json()["confirmation_required"]
    link = r.json()["delivery"]["link"]
    assert f"/p/{p['pid']}/auth/v1/verify?token=" in link
    r = sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "eu@example.com", "password": "secret123"},
                headers=anon)
    assert r.status_code == 403 and r.json()["error"]["code"] == "email_not_confirmed"
    # A wrong password says nothing about confirmation.
    r = sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "eu@example.com", "password": "nopenope"},
                headers=anon)
    assert r.status_code == 401
    tok = link.split("token=")[1].split("&")[0]
    # Kept hashed at rest.
    rows = sql(sc, p, "select token_hash from auth.email_tokens")["rows"]
    assert tok not in json.dumps(rows) and hashlib.sha256(tok.encode()).hexdigest() in json.dumps(rows)
    # Opening the link shows a page (a scanner fetching it uses nothing); the button confirms.
    page = sc.get(f"{b}/auth/v1/verify", params={"token": tok, "type": "signup"})
    assert page.status_code == 200 and "<form method=post>" in page.text and "frame-ancestors 'none'" in page.headers[
        "content-security-policy"]
    r = sc.post(f"{b}/auth/v1/verify", data={"token": tok, "type": "signup"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("https://app.example.com#")
    assert sc.post(f"{b}/auth/v1/verify", json={"token": tok, "type": "signup"}).status_code == 422  # single-use
    r = sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "eu@example.com", "password": "secret123"},
                headers=anon)
    assert r.status_code == 200 and r.json()["user"]["email_confirmed_at"]


@needs_pg
def test_signup_reveals_nothing_about_existing_addresses(sc, cproject, sapp, mailbox):
    """TM-ACCOUNTS-14 (was the documented 409): with a mail relay, the reply for an address that
    has an account is byte-for-byte the reply for a new one."""
    p = cproject
    b, anon = p["base"], p["anon"]
    sc.post(f"{p['base']}/auth/v1/admin/users", json={"email": "known@example.com", "password": "secret123"},
            headers=p["service"])
    pf = sapp.state.platform
    pf.settings = dataclasses.replace(pf.settings, smtp_host="smtp.internal", public_url="https://strata.example",
                                      strata_show_links=False)
    known = sc.post(f"{b}/auth/v1/signup", json={"email": "known@example.com", "password": "other123"}, headers=anon)
    fresh = sc.post(f"{b}/auth/v1/signup", json={"email": "fresh@example.com", "password": "other123"}, headers=anon)
    assert known.status_code == fresh.status_code == 200 and known.content == fresh.content
    assert [m["To"] for m in mailbox] == ["fresh@example.com"]
    assert mailbox[0].get_content().count("https://strata.example/p/") == 1
    # The existing user's password is untouched.
    assert sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "known@example.com", "password": "secret123"},
                   headers=anon).status_code == 200


@needs_pg
def test_a_strangers_repeat_signup_cannot_decide_a_pending_users_password(sc, cproject):
    """Mallory signs up first with Victor's address; Victor signs up too. Each link confirms the
    password of its own sign-up, so the newest email Victor gets confirms his."""
    p = cproject
    b, anon = p["base"], p["anon"]
    m = sc.post(f"{b}/auth/v1/signup", json={"email": "victor@example.com", "password": "mallory99"}, headers=anon).json()
    v = sc.post(f"{b}/auth/v1/signup", json={"email": "victor@example.com", "password": "victor99"}, headers=anon).json()
    vt = v["delivery"]["link"].split("token=")[1].split("&")[0]
    # With the password, a link confirms only the sign-up it was sent for.
    mt = m["delivery"]["link"].split("token=")[1].split("&")[0]
    assert sc.post(f"{b}/auth/v1/verify", json={"type": "signup", "token": mt, "password": "victor99"}).status_code == 403
    assert sc.post(f"{b}/auth/v1/verify", json={"type": "signup", "token": vt}).status_code == 200
    tok = lambda pw: sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "victor@example.com", "password": pw},
                             headers=anon).status_code
    assert tok("victor99") == 200 and tok("mallory99") == 401
    # Confirming ended the other pending links.
    assert sc.post(f"{b}/auth/v1/verify", json={"type": "signup", "token": mt}).status_code == 422


@needs_pg
def test_links_go_only_to_allowed_origins(sc, cproject):
    """TM-ACCOUNTS-13: no open redirect. The origin must match exactly."""
    p = cproject
    b, anon = p["base"], p["anon"]
    for bad in ("https://evil.example", "https://app.example.com.evil.example/", "http://app.example.com/",
                "https://app.example.com:8443/", "//evil.example", "javascript:alert(1)", "http://localhost:3001"):
        r = sc.post(f"{b}/auth/v1/signup", params={"redirect_to": bad},
                    json={"email": "r@example.com", "password": "secret123"}, headers=anon)
        assert r.status_code == 422, bad
    r = sc.post(f"{b}/auth/v1/signup", params={"redirect_to": "http://localhost:3000/welcome?x=1"},
                json={"email": "r@example.com", "password": "secret123"}, headers=anon)
    tok = r.json()["delivery"]["link"].split("token=")[1].split("&")[0]
    # The allow-list is checked again when the link is used: removed since, not a target.
    sc.patch(f"/strata/v1/projects/{p['pid']}/auth/settings", json={"redirect_urls": []}, headers=p["h"])
    r = sc.post(f"{b}/auth/v1/verify", data={"token": tok, "type": "signup"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("https://app.example.com#")


@needs_pg
def test_links_expire_after_a_day_and_resend_is_quiet_and_limited(sc, cproject):
    p = cproject
    b, anon = p["base"], p["anon"]
    r = sc.post(f"{b}/auth/v1/signup", json={"email": "late@example.com", "password": "secret123"}, headers=anon).json()
    tok = r["delivery"]["link"].split("token=")[1].split("&")[0]
    assert sql(sc, p, "select (expires_at - created_at) = interval '24 hours' as ok from auth.email_tokens")["rows"][0]
    sql(sc, p, "update auth.email_tokens set expires_at = now() - interval '1 second'")
    assert sc.post(f"{b}/auth/v1/verify", json={"type": "signup", "token": tok}).status_code == 422
    same = [sc.post(f"{b}/auth/v1/resend", json={"type": "signup", "email": e}, headers=anon)
            for e in ("late@example.com", "nobody@example.com")]
    assert same[0].status_code == same[1].status_code == 200
    assert same[0].json()["message"] == same[1].json()["message"] and "delivery" not in same[1].json()
    for _ in range(6):
        last = sc.post(f"{b}/auth/v1/resend", json={"type": "signup", "email": "late@example.com"}, headers=anon)
    assert last.status_code == 200 and "delivery" not in last.json()  # over 5 an hour: nothing sent
    n = sql(sc, p, "select count(*) as n from auth.email_tokens")["rows"][0]
    assert (n["n"] if isinstance(n, dict) else n[0]) == 5
