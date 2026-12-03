"""One account may create at most CP_MAX_FREE_ORGS_PER_ACCOUNT (4) Free organizations
(limits.check_free_orgs; docs/strata.md, "Plans and limits"; docs/threat-model.md).

Every self-serve way to create one is capped: the console (POST /strata/v1/orgs, counted per
Strata account), POST /v1/signup and a first Git sign-in (counted per address). Paid organizations
aren't counted; an upgrade frees a slot, a move back to Free is refused over the cap, offboarded
organizations don't count, and handing one to another owner frees nothing. A platform
administrator's onboarding (POST /v1/tenants) is exempt."""
import dataclasses
import os
import threading
import time
import uuid
from datetime import timedelta
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app, errors
from control_plane.config import Settings
from control_plane.limits import check_free_orgs, free_orgs_used
from control_plane.models import Principal, Tenant
from tests.conftest import ADMIN, DATABASE_URL, auth
from tests.servers import FakeGitHub
from tests.test_strata import account, run

NEXT = "Delete an unused Free organization, or upgrade one to a paid plan."
REDIRECT = "http://127.0.0.1:9/callback"


@pytest.fixture
def github():
    s = FakeGitHub()
    yield s
    s.close()


@pytest.fixture
def cap():
    return 4


@pytest.fixture
def capp(settings, github, cap):
    return create_app(dataclasses.replace(
        settings, strata_show_links=True, max_free_orgs_per_account=cap, allow_private_webhooks=True,
        github_client_id=github.client_id, github_client_secret=github.client_secret,
        github_oauth_url=github.url, github_api_url=github.url))


@pytest.fixture
def c(capp):
    with TestClient(capp) as client:
        yield client


def new_org(c, s, name="Org", plan="free", status=201):
    r = c.post("/strata/v1/orgs", json={"name": name, "plan": plan}, headers=s)
    assert r.status_code == status, r.text
    return r.json()


def org_h(c, s, oid):
    r = c.post(f"/strata/v1/orgs/{oid}/token", headers=s)
    assert r.status_code == 200, r.text
    return auth(r.json()["token"])


def assert_capped(r, used=4, limit=4):
    assert r.status_code == 403, r.text
    e = r.json()["error"]
    assert e["code"] == "limit_reached" and e["next_step"] == NEXT and not e["retryable"]
    assert e["details"]["limit_name"] == "free_organizations"
    assert (e["details"]["used"], e["details"]["limit"]) == (used, limit)
    assert f"already has {used} Free organizations" in e["message"]


def signup(c, email, **kw):
    return c.post("/v1/signup", json={"email": email, "name": "Dev", "tenant_slug": f"t-{uuid.uuid4().hex[:8]}",
                                      **kw}, headers={"Idempotency-Key": uuid.uuid4().hex})


def tenants(app, **where):
    with app.state.platform.sessions() as db:
        return list(db.scalars(select(Tenant).filter_by(**where)))


# ---- the console: POST /strata/v1/orgs, per Strata account -----------------------------------------

def test_console_fifth_free_org_is_refused_and_paid_ones_are_not_counted(c, capp):
    s = account(c, "four@example.com")
    for i in range(4):
        new_org(c, s, f"Free {i}")
    before = len(tenants(capp))
    assert_capped(c.post("/strata/v1/orgs", json={"name": "Fifth", "plan": "free"}, headers=s))
    assert len(tenants(capp)) == before  # nothing was created
    me = c.get("/strata/v1/me", headers=s).json()
    assert me["free_organizations"] == {"used": 4, "limit": 4} and len(me["organizations"]) == 4
    # Pro (pay as you go) isn't counted nor capped.
    for i in range(2):
        assert new_org(c, s, f"Pro {i}", plan="pro")["plan"] == "pro"
    assert c.get("/strata/v1/me", headers=s).json()["free_organizations"]["used"] == 4
    # Another account has its own four.
    other = account(c, "other@example.com")
    new_org(c, other, "Mine")
    assert c.get("/strata/v1/me", headers=other).json()["free_organizations"] == {"used": 1, "limit": 4}


def test_console_shows_the_message_on_the_new_organization_form():
    """The form's errors go through busy() into errorBox(), which shows the message and next_step;
    the form also warns before submitting when the account is at the limit."""
    js = open(os.path.join(os.path.dirname(__file__), "..", "control_plane", "strata", "static", "app.js")).read()
    form = js[js.index("async function rNewOrg"):js.index("async function waitOrgReady")]
    assert "acct('/orgs', { method: 'POST'" in form and "}, err);" in form  # busy(btn, ..., err)
    assert "me.free_organizations" in form and "Delete an unused Free organization, or upgrade one" in form
    box = js[js.index("function errorBox"):js.index("function loading")]
    assert "next_step" in box


def test_offboarded_orgs_do_not_count(c, capp):
    s = account(c, "tidy@example.com")
    orgs = [new_org(c, s, f"Free {i}") for i in range(4)]
    run(capp, 5)
    assert_capped(c.post("/strata/v1/orgs", json={"name": "Fifth"}, headers=s))
    gone = orgs[0]["id"]
    r = c.post(f"/v1/tenants/{gone}:offboard", headers=org_h(c, s, gone))
    assert r.status_code == 202, r.text
    run(capp, 10)
    assert tenants(capp, id=gone)[0].state in ("offboarding", "deleted")
    assert c.get("/strata/v1/me", headers=s).json()["free_organizations"]["used"] == 3
    new_org(c, s, "Fifth")  # the slot is free again
    assert_capped(c.post("/strata/v1/orgs", json={"name": "Sixth"}, headers=s))


def test_upgrade_frees_a_slot_and_a_downgrade_over_the_cap_is_refused(c, capp):
    s = account(c, "upgrader@example.com")
    orgs = [new_org(c, s, f"Free {i}") for i in range(4)]
    run(capp, 5)
    up = orgs[0]["id"]
    h = org_h(c, s, up)
    r = c.post(f"/v1/tenants/{up}/billing/payment-method", headers=h,
               json={"token": "tok_visa", "address": {"country": "US"}})
    assert r.status_code == 200, r.text
    r = c.post(f"/v1/tenants/{up}:upgrade", json={"plan": "payg", "accept_charges": True}, headers=h)
    assert r.status_code == 200 and r.json()["effective_plan"] == "payg", r.text
    assert c.get("/strata/v1/me", headers=s).json()["free_organizations"]["used"] == 3
    new_org(c, s, "Free 4")  # the upgrade freed a slot
    # Back to Free would make five: refused, and the organization stays on its paid plan.
    admin = auth(ADMIN)
    r = c.patch(f"/v1/tenants/{up}", json={"plan": "free"}, headers=admin)
    assert r.status_code == 403 and r.json()["error"]["code"] == "limit_reached", r.text
    assert r.json()["error"]["details"]["used"] == 4
    assert tenants(capp, id=up)[0].plan == "payg"
    # With a slot free (one offboarded), the move is allowed and it counts again.
    c.post(f"/v1/tenants/{orgs[1]['id']}:offboard", headers=org_h(c, s, orgs[1]["id"]))
    run(capp, 10)
    r = c.patch(f"/v1/tenants/{up}", json={"plan": "free"}, headers=admin)
    assert r.status_code == 200 and tenants(capp, id=up)[0].plan == "free", r.text
    assert c.get("/strata/v1/me", headers=s).json()["free_organizations"]["used"] == 4
    # Paid to paid, and moving tenants nobody self-served, are never refused.
    r = c.post("/v1/tenants", headers=admin, json={"slug": "corp-x", "name": "Corp", "home_region": "us-east-1",
                                                    "plan": "payg", "admin_email": "upgrader@example.com"})
    assert r.status_code == 202, r.text
    corp = r.json()["tenant"]["id"]
    assert c.patch(f"/v1/tenants/{corp}", json={"plan": "free"}, headers=admin).status_code == 200


def test_handing_an_org_to_another_owner_frees_no_slot(c, capp):
    """Counted by the account that created it, not by who owns it now: otherwise one account could
    make Free organizations without end and pass each to a throwaway account."""
    from tests.test_strata_team import join

    s = account(c, "maker@example.com")
    orgs = [new_org(c, s, f"Free {i}") for i in range(4)]
    run(capp, 5)
    oid = orgs[0]["id"]
    taker = join(c, s, oid, "taker@example.com", role="owner")
    r = c.post(f"/strata/v1/orgs/{oid}/leave", headers=s)
    assert r.status_code == 200, r.text
    me = c.get("/strata/v1/me", headers=s).json()
    assert len(me["organizations"]) == 3 and me["free_organizations"]["used"] == 4
    assert_capped(c.post("/strata/v1/orgs", json={"name": "Again"}, headers=s))
    # The new owner didn't create it, so it costs them nothing either.
    assert c.get("/strata/v1/me", headers=taker).json()["free_organizations"]["used"] == 0
    new_org(c, taker, "Taker's own")


def test_accounts_already_over_the_cap_keep_what_they_have(c, capp):
    s = account(c, "early@example.com")
    orgs = [new_org(c, s, f"Free {i}") for i in range(4)]
    run(capp, 5)
    p = capp.state.platform
    p.settings = dataclasses.replace(p.settings, max_free_orgs_per_account=2)
    me = c.get("/strata/v1/me", headers=s).json()
    assert len(me["organizations"]) == 4 and me["free_organizations"] == {"used": 4, "limit": 2}
    for o in orgs:  # every one still works
        assert c.get(f"/v1/tenants/{o['id']}", headers=org_h(c, s, o["id"])).json()["state"] == "ready"
    assert_capped(c.post("/strata/v1/orgs", json={"name": "More"}, headers=s), used=4, limit=2)
    new_org(c, s, "Paid", plan="pro")


# ---- POST /v1/signup and Git sign-up: per address -------------------------------------------------------

def test_v1_signup_fifth_free_tenant_for_one_address_is_refused(c, capp):
    for _ in range(4):
        assert signup(c, "Repeat@Example.com").status_code == 202
    r = signup(c, "repeat@example.com")  # the address in any case
    assert_capped(r)
    assert r.json()["error"]["scope"] == "signup"
    assert len(tenants(capp, created_by_email="repeat@example.com")) == 4
    assert signup(c, "someone-else@example.com").status_code == 202
    # A replay of an earlier sign-up still answers with what it did (it creates nothing).
    key = uuid.uuid4().hex
    body = {"email": "replay@example.com", "name": "Dev", "tenant_slug": "replay-1"}
    assert c.post("/v1/signup", json=body, headers={"Idempotency-Key": key}).status_code == 202
    for i in range(3):
        assert signup(c, "replay@example.com").status_code == 202
    r = c.post("/v1/signup", json=body, headers={"Idempotency-Key": key})
    assert r.status_code == 200 and r.headers.get("Idempotent-Replayed") == "true", r.text


def test_console_orgs_count_for_the_address_on_v1_signup_but_not_the_other_way(c, capp):
    """A console account's organizations are attributed to its address too, so /v1/signup with that
    address can't add four more. Sign-ups with an address (unconfirmed when made) never count
    against a console account: a stranger can't use up someone's console allowance."""
    s = account(c, "both@example.com")
    for i in range(4):
        new_org(c, s, f"Free {i}")
    assert_capped(signup(c, "both@example.com"))
    for _ in range(4):
        assert signup(c, "victim@example.com").status_code == 202
    v = account(c, "victim@example.com")
    new_org(c, v, "Still mine")


def test_git_first_sign_in_is_capped_per_address(c, capp, github):
    def flow(user):
        start = c.get("/v1/auth/git/start", params={"redirect_uri": REDIRECT}).json()
        loc = httpx.get(start["authorization_url"], follow_redirects=False).headers["location"]
        back = {k: v[0] for k, v in parse_qs(urlparse(loc).query).items()}
        github.codes[back["code"]]["user"] = user
        return c.post("/v1/auth/git/callback", json=back)

    for _ in range(4):
        assert signup(c, "octo@example.com").status_code == 202
    octo = {"id": 583231, "login": "octo-cat", "name": "Octo",
            "emails": [{"email": "octo@example.com", "primary": True, "verified": True}]}
    assert_capped(flow(octo))
    with capp.state.platform.sessions() as db:
        assert db.scalars(select(Principal).where(Principal.external_id == "github|583231")).first() is None
    other = {"id": 7, "login": "hub", "name": "Hub",
             "emails": [{"email": "hub@example.com", "primary": True, "verified": True}]}
    r = flow(other)
    assert r.status_code == 202 and r.json()["signed_up"] is True, r.text
    assert tenants(capp, id=r.json()["tenant"]["id"])[0].created_by_email == "hub@example.com"


def test_platform_onboarding_is_exempt(c, capp):
    admin = auth(ADMIN)
    for i in range(6):
        r = c.post("/v1/tenants", headers=admin, json={"slug": f"free-{i}", "name": f"Free {i}",
                                                        "home_region": "us-east-1", "plan": "free",
                                                        "admin_email": "ops@example.com"})
        assert r.status_code == 202, r.text
    assert all(t.created_by_account is None and t.created_by_email is None
               for t in tenants(capp) if t.slug.startswith("free-"))
    assert signup(c, "ops@example.com").status_code == 202  # nothing was attributed to the address


# ---- the setting ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("cap", [2])
def test_the_setting_changes_the_number(c, capp, cap):
    s = account(c, "two@example.com")
    new_org(c, s, "One")
    new_org(c, s, "Two")
    assert_capped(c.post("/strata/v1/orgs", json={"name": "Three"}, headers=s), used=2, limit=2)
    for _ in range(2):
        assert signup(c, "two-v1@example.com").status_code == 202
    assert_capped(signup(c, "two-v1@example.com"), used=2, limit=2)


@pytest.mark.parametrize("cap", [0])
def test_zero_means_no_cap(c, capp, cap):
    s = account(c, "many@example.com")
    for i in range(6):
        new_org(c, s, f"Free {i}")
    assert c.get("/strata/v1/me", headers=s).json()["free_organizations"] == {"used": 6, "limit": 0}


def test_setting_from_environment(monkeypatch):
    assert Settings().max_free_orgs_per_account == 4
    assert Settings.from_env().max_free_orgs_per_account == 4
    monkeypatch.setenv("CP_MAX_FREE_ORGS_PER_ACCOUNT", "7")
    assert Settings.from_env().max_free_orgs_per_account == 7


# ---- existing tenants: migration 0037 attributes them ------------------------------------------------------

@pytest.fixture(params=["sqlite"] + (["postgres"] if DATABASE_URL else []))
def old_store(request, tmp_path):
    from sqlalchemy import text

    from control_plane import migrate
    from control_plane.db import make_engine

    url = f"sqlite:///{tmp_path}/old.db" if request.param == "sqlite" else DATABASE_URL
    eng = make_engine(url)
    if request.param == "postgres":
        with eng.begin() as conn:
            conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    migrate.upgrade(eng, "0036")
    yield eng
    eng.dispose()


def test_migration_attributes_existing_tenants(old_store):
    from sqlalchemy import insert

    from control_plane import migrate
    from control_plane.models import StrataMembership

    t, p, m = Tenant.__table__, Principal.__table__, StrataMembership.__table__
    rows = {"console": ("Alice@Example.com", "email"), "signup": ("Bob@Example.com", "email"),
            "git": ("carol@example.com", "git"), "contract": ("ops@corp.example", "sso")}
    with old_store.begin() as conn:
        for slug, (email, source) in rows.items():
            conn.execute(insert(t).values(id=f"tnt_{slug}", slug=slug, name=slug, home_region="us-east-1",
                                          plan="free", state="ready"))
            conn.execute(insert(p).values(id=f"prn_{slug}", tenant_id=f"tnt_{slug}", kind="user", name=slug,
                                          email=email, auth_source=source))
        # The console organization: its creator's membership, then a member invited later.
        later = clock.now() + timedelta(days=1)
        conn.execute(insert(m).values(id="mem_1", account_id="acc_alice", tenant_id="tnt_console",
                                      principal_id="prn_console", role="owner"))
        conn.execute(insert(p).values(id="prn_late", tenant_id="tnt_console", kind="user", name="late",
                                      email="late@example.com", auth_source="email",
                                      created_at=later))
        conn.execute(insert(m).values(id="mem_2", account_id="acc_late", tenant_id="tnt_console",
                                      principal_id="prn_late", role="owner",
                                      created_at=later))
    migrate.upgrade(old_store)
    with old_store.connect() as conn:
        got = {r.slug: (r.created_by_account, r.created_by_email)
               for r in conn.execute(select(t.c.slug, t.c.created_by_account, t.c.created_by_email))}
    assert got == {"console": ("acc_alice", "alice@example.com"), "signup": (None, "bob@example.com"),
                   "git": (None, "carol@example.com"), "contract": (None, None)}


# ---- race safety ------------------------------------------------------------------------------------------

def _free_tenant(acc_id: str) -> Tenant:
    slug = f"race-{uuid.uuid4().hex[:8]}"
    return Tenant(slug=slug, name=slug, home_region="us-east-1", plan="free", state="ready",
                  created_by_account=acc_id, created_by_email=None, policy={})


def test_a_second_creation_waits_for_the_first_and_sees_its_tenant(c, capp):
    """Two creations at a count of 3: the second waits on the creator's lock until the first has
    committed its tenant, then counts 4 and is refused (an advisory lock on Postgres; this
    process's lock on SQLite)."""
    s = account(c, "race@example.com")
    for i in range(3):
        new_org(c, s, f"Free {i}")
    acc_id = c.get("/strata/v1/me", headers=s).json()["id"]
    p = capp.state.platform
    first = p.sessions()
    check_free_orgs(first, p.settings, account_id=acc_id, email="race@example.com")  # 3: allowed, lock held
    first.add(_free_tenant(acc_id))
    first.flush()
    outcome = {}

    def second():
        with p.sessions() as db:
            try:
                check_free_orgs(db, p.settings, account_id=acc_id, email="race@example.com")
                outcome["result"] = "allowed"
            except errors.LimitReached as exc:
                outcome["result"] = exc.details["used"]

    t = threading.Thread(target=second)
    t.start()
    time.sleep(0.5)
    assert t.is_alive() and not outcome  # waiting for the first to finish
    first.commit()
    first.close()
    t.join(30)
    assert outcome == {"result": 4}
    with p.sessions() as db:
        assert free_orgs_used(db, account_id=acc_id) == 4


def test_a_refused_or_rolled_back_creation_releases_the_lock(c, capp):
    s = account(c, "release@example.com")
    acc_id = c.get("/strata/v1/me", headers=s).json()["id"]
    p = capp.state.platform
    with p.sessions() as db:
        check_free_orgs(db, p.settings, account_id=acc_id)
        db.rollback()
    with p.sessions() as db:
        check_free_orgs(db, p.settings, account_id=acc_id)
    # (the session closed without commit: released too)
    new_org(c, s, "After")


@pytest.mark.skipif(not DATABASE_URL, reason="concurrent requests need the metadata store on Postgres "
                                              "(CP_TEST_DATABASE_URL); SQLite's test store is one shared connection")
def test_concurrent_creations_never_exceed_the_cap(c, capp):
    s = account(c, "burst@example.com")
    new_org(c, s, "Free 0")
    new_org(c, s, "Free 1")

    def make(i):
        return c.post("/strata/v1/orgs", json={"name": f"Burst {i}", "plan": "free"}, headers=s).status_code

    with ThreadPoolExecutor(6) as pool:
        codes = list(pool.map(make, range(6)))
    assert sorted(codes) == [201, 201, 403, 403, 403, 403], codes
    assert c.get("/strata/v1/me", headers=s).json()["free_organizations"]["used"] == 4
    # And through /v1/signup, one address at once from many clients.
    with ThreadPoolExecutor(6) as pool:
        codes = list(pool.map(lambda _: signup(c, "burst-v1@example.com").status_code, range(6)))
    assert sorted(codes) == [202] * 4 + [403] * 2, codes
