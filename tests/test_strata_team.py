"""An organization's team (strata/team.py): roles, invitations, changing roles, removing members and
leaving. Threat-model rows TM-TEAM-1..8 (docs/threat-model.md), one regression test (or more) each."""
import dataclasses
import json
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from control_plane.strata import team as T
from tests.test_strata import account, org, run, sapp, sc  # noqa: F401  (fixtures)
from tests.test_strata_mfa import enrol

PW = "correct horse"


# ---- helpers ---------------------------------------------------------------------------------------------

def bearer(tok):
    return {"Authorization": f"Bearer {tok}"}


def invite(sc, s, oid, emails, role="developer", status=201):
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": emails, "role": role}, headers=s)
    assert r.status_code == status, r.text
    return r.json()


def token_of(result):
    return result["delivery"]["link"].split("token=")[1]


def join(sc, s, oid, email, role="developer", password=PW):
    """Invite `email` and accept with a new account made from the link: its session headers."""
    res = invite(sc, s, oid, email, role)["results"][0]
    r = sc.post("/strata/v1/invitations/signup", json={"token": token_of(res), "password": password})
    assert r.status_code == 200, r.text
    return bearer(r.json()["session"])


def members(sc, s, oid):
    r = sc.get(f"/strata/v1/orgs/{oid}/members", headers=s)
    assert r.status_code == 200, r.text
    return r.json()


def acct_id(sc, s, oid, email):
    return next(m["account_id"] for m in members(sc, s, oid)["items"] if m["email"] == email)


def org_token(sc, s, oid):
    r = sc.post(f"/strata/v1/orgs/{oid}/token", headers=s)
    assert r.status_code == 200, r.text
    return r.json()


def _db(app):
    return app.state.platform.sessions()


def _audit(app, action, **match):
    from control_plane.models import AuditEvent

    with _db(app) as db:
        rows = list(db.scalars(select(AuditEvent).where(AuditEvent.action == action)))
    return [e for e in rows if all(e.details.get(k) == v for k, v in match.items())]


@pytest.fixture
def team(sc, sapp):
    """An owner with an organization (onboarded) and a project in it."""
    s = account(sc, "owner@example.com")
    o, t, h = org(sc, s, plan="pro")
    run(sapp, 5)
    r = sc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "app"}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"]
    run(sapp)
    return {"s": s, "oid": o["id"], "h": h, "pid": pid, "ws": t["workspace_id"]}


def level(sapp, principal_id, tenant_id, pid):
    from control_plane.authz import Ctx, effective_level
    from control_plane.models import Project

    with _db(sapp) as db:
        p = db.get(Project, pid)
        ctx = Ctx(principal_id=principal_id, kind="user", tenant_id=tenant_id, person_id=principal_id)
        return effective_level(db, ctx, tenant_id, p.workspace_id, p.id)[0]


def principal_of(sapp, oid, email):
    from control_plane.models import StrataAccount, StrataMembership

    with _db(sapp) as db:
        return db.scalars(select(StrataMembership.principal_id).join(
            StrataAccount, StrataAccount.id == StrataMembership.account_id).where(
            StrataMembership.tenant_id == oid, StrataAccount.email == email)).one()


# ---- parsing and roles ---------------------------------------------------------------------------------

def test_addresses_are_split_on_commas_and_new_lines_lower_cased_and_deduplicated():
    good, bad = T.parse_emails("Ada@Example.com, grace@example.com\n\nada@example.com; <linus@example.org>\tnot-an-email")
    assert good == ["ada@example.com", "grace@example.com", "linus@example.org"] and bad == ["not-an-email"]
    assert T.parse_emails(["a@x.io", " A@X.io "]) == (["a@x.io"], [])


def test_each_role_maps_onto_the_control_planes_authorization(sc, sapp, team):
    from control_plane.authz import EDITOR, OWNER, VIEWER

    oid, pid = team["oid"], team["pid"]
    for email, role, want in [("admin@example.com", "admin", OWNER), ("dev@example.com", "developer", EDITOR),
                              ("ro@example.com", "read_only", VIEWER)]:
        s = join(sc, team["s"], oid, email, role)
        assert level(sapp, principal_of(sapp, oid, email), oid, pid) == want
        h = bearer(org_token(sc, s, oid)["token"])
        assert sc.get(f"/v1/projects/{pid}", headers=h).status_code == 200
        r = sc.post("/v1/projects", json={"workspace_id": team["ws"], "name": f"p-{role}"[:20]}, headers=h)
        assert r.status_code == (403 if role == "read_only" else 202), (role, r.text)
        team[role] = s
    # An administrator manages the team and the projects, but not the organization itself.
    a = team["admin"]
    assert sc.patch(f"/strata/v1/orgs/{oid}/settings", json={"require_mfa": False}, headers=a).status_code == 403
    ha = bearer(org_token(sc, a, oid)["token"])
    r = sc.post(f"/v1/tenants/{oid}:offboard", headers={**ha, "Idempotency-Key": "k1"})
    assert r.status_code == 403
    assert members(sc, a, oid)["can_manage"] and members(sc, a, oid)["grantable_roles"] == ["admin", "developer", "read_only"]
    assert not members(sc, team["developer"], oid)["can_manage"]
    me = sc.get("/strata/v1/me", headers=team["developer"]).json()
    assert me["organizations"][0]["role"] == "developer"


# ---- the invitation flow ---------------------------------------------------------------------------------

def test_invite_a_new_person_who_signs_up_from_the_link(sc, sapp, team):
    oid = team["oid"]
    res = invite(sc, team["s"], oid, "Newbie@Example.com, other@example.com", "developer")
    assert [r["status"] for r in res["results"]] == ["invited", "invited"]
    tok = token_of(res["results"][0])
    assert res["results"][0]["delivery"]["link"].endswith(f"/dashboard/invite?token={tok}")
    pend = sc.get(f"/strata/v1/orgs/{oid}/invitations", headers=team["s"]).json()["items"]
    assert {p["email"] for p in pend} == {"newbie@example.com", "other@example.com"}
    assert all(p["state"] == "pending" and p["invited_by"] == "owner@example.com" for p in pend)
    look = sc.post("/strata/v1/invitations/lookup", json={"token": tok}).json()
    assert look["email"] == "newbie@example.com" and look["role"] == "developer" and look["signed_in_as"] is None
    assert look["organization"]["name"] == "Acme Labs" and look["invited_by"] == "owner@example.com"
    r = sc.post("/strata/v1/invitations/signup", json={"token": tok, "password": "short"})
    assert r.status_code == 422  # a password as at sign-up
    r = sc.post("/strata/v1/invitations/signup", json={"token": tok, "password": PW})
    assert r.status_code == 200 and r.json()["organization"]["role"] == "developer"
    s = bearer(r.json()["session"])
    # Confirmed by the link itself: signing in with the password works straight away.
    assert sc.post("/strata/v1/signin", json={"email": "newbie@example.com", "password": PW}).status_code == 200
    ms = members(sc, s, oid)
    assert [(m["email"], m["role"], m["you"], m["mfa"]) for m in ms["items"]] == [
        ("owner@example.com", "owner", False, False), ("newbie@example.com", "developer", True, False)]
    assert {p["email"] for p in sc.get(f"/strata/v1/orgs/{oid}/invitations", headers=team["s"]).json()["items"]} \
        == {"other@example.com"}
    assert _audit(sapp, "team.invite", email="newbie@example.com") and _audit(sapp, "team.invite_accept")


def test_an_existing_account_accepts_with_its_own_session_case_insensitively(sc, sapp, team):
    s = account(sc, "bob@example.com")
    res = invite(sc, team["s"], team["oid"], "BOB@Example.COM", "read_only")["results"][0]
    look = sc.post("/strata/v1/invitations/lookup", json={"token": token_of(res)}, headers=s).json()
    assert look["signed_in_as"] == "bob@example.com" and look["email_matches"]
    # Signing up again with the link isn't a way into an existing account.
    r = sc.post("/strata/v1/invitations/signup", json={"token": token_of(res), "password": "new-password-1"})
    assert r.status_code == 409 and r.json()["error"]["details"]["signin_required"]
    r = sc.post("/strata/v1/invitations/accept", json={"token": token_of(res)}, headers=s)
    assert r.status_code == 200 and r.json()["organization"]["role"] == "read_only"
    assert [o["id"] for o in sc.get("/strata/v1/me", headers=s).json()["organizations"]] == [team["oid"]]
    assert sc.post("/strata/v1/signin", json={"email": "bob@example.com", "password": PW}).status_code == 200


def test_already_members_and_pending_addresses_and_resend(sc, sapp, team):
    oid = team["oid"]
    first = invite(sc, team["s"], oid, "owner@example.com, pat@example.com")["results"]
    assert [r["status"] for r in first] == ["already_member", "invited"]
    # Again within the minute: not sent again.
    assert invite(sc, team["s"], oid, "pat@example.com")["results"][0]["status"] == "already_invited"
    iid = first[1]["id"]
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations/{iid}/resend", headers=team["s"])
    assert r.status_code == 429
    clock.advance(61)
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations/{iid}/resend", headers=team["s"])
    assert r.status_code == 200 and r.json()["sends"] == 2
    new_tok = token_of(r.json())
    # The resent link replaces the old one (TM-TEAM-1).
    assert sc.post("/strata/v1/invitations/lookup", json={"token": token_of(first[1])}).status_code == 422
    assert sc.post("/strata/v1/invitations/lookup", json={"token": new_tok}).status_code == 200
    r = sc.delete(f"/strata/v1/orgs/{oid}/invitations/{iid}", headers=team["s"])
    assert r.status_code == 200
    assert sc.post("/strata/v1/invitations/lookup", json={"token": new_tok}).status_code == 422
    assert sc.get(f"/strata/v1/orgs/{oid}/invitations", headers=team["s"]).json()["items"] == []
    assert _audit(sapp, "team.invite_resend") and _audit(sapp, "team.invite_revoke")


def test_emailed_invitations_use_the_public_url(settings, monkeypatch):
    """A mailed link is built only from CP_PUBLIC_URL, never from the request's Host header."""
    sent = []
    import control_plane.mail as mail

    monkeypatch.setattr(mail, "send", lambda settings, msg: sent.append(msg))
    app = create_app(dataclasses.replace(settings, smtp_host="smtp.internal", public_url="https://strata.example",
                                         strata_show_links=True))
    with TestClient(app) as c:
        s = account_mailed(c, sent)
        o, _, _ = org(c, s)
        res = c.post(f"/strata/v1/orgs/{o['id']}/invitations", json={"emails": "zed@example.com"},
                     headers={**s, "Host": "evil.example"}).json()
        assert "delivery" not in res["results"][0]  # mailed, not shown
        msg = sent[-1]
        assert msg["To"] == "zed@example.com" and "https://strata.example/dashboard/invite?token=inv_" in msg.get_content()
        assert "evil.example" not in msg.get_content() and "Acme Labs" in msg.get_content()


def account_mailed(c, sent, email="owner@example.com"):
    assert c.post("/strata/v1/signup", json={"email": email, "password": PW}).status_code == 202
    link = [w for w in sent[-1].get_content().split() if "/dashboard/verify?token=" in w][0]
    r = c.post("/strata/v1/verify", json={"token": link.split("token=")[1], "password": PW})
    return bearer(r.json()["session"])


# ---- TM-TEAM-1: invite token theft and replay -----------------------------------------------------------

def test_tm_team_1_an_invitation_link_works_once_expires_and_is_stored_hashed(sc, sapp, team):
    from control_plane.models import StrataInvitation

    oid = team["oid"]
    res = invite(sc, team["s"], oid, "una@example.com")["results"][0]
    tok = token_of(res)
    assert tok.startswith("inv_") and len(tok) > 40
    with _db(sapp) as db:
        row = db.get(StrataInvitation, res["id"])
        assert tok not in json.dumps({c.name: str(getattr(row, c.name)) for c in row.__table__.columns})
    r = sc.post("/strata/v1/invitations/signup", json={"token": tok, "password": PW})
    assert r.status_code == 200
    # Replay, by the same person or anyone else: refused.
    assert sc.post("/strata/v1/invitations/signup", json={"token": tok, "password": "another-pass"}).status_code == 422
    assert sc.post("/strata/v1/invitations/accept", json={"token": tok}, headers=bearer(r.json()["session"])).status_code == 422
    # Seven days, then it expires.
    late = token_of(invite(sc, team["s"], oid, "late@example.com")["results"][0])
    clock.advance(7 * 86400 + 1)
    assert sc.post("/strata/v1/invitations/lookup", json={"token": late}).status_code == 422
    assert sc.post("/strata/v1/invitations/signup", json={"token": late, "password": PW}).status_code == 422
    s = bearer(sc.post("/strata/v1/signin", json={"email": "owner@example.com", "password": PW}).json()["session"])
    exp = sc.get(f"/strata/v1/orgs/{oid}/invitations", headers=s).json()["items"]
    assert [i["state"] for i in exp] == ["expired"]


def test_tm_team_1_a_link_is_claimed_once_even_when_used_twice_at_once(sc, sapp, team):
    """Two accepts of one link: the conditional UPDATE lets exactly one through."""
    from control_plane.models import StrataAccount

    res = invite(sc, team["s"], team["oid"], "twice@example.com")["results"][0]
    s = account(sc, "twice@example.com")
    with _db(sapp) as db:
        inv, _ = T._live(db, token_of(res))
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == "twice@example.com")).one()
        assert T._claim(db, inv, token_of(res), acc.id) is True
        assert T._claim(db, inv, token_of(res), acc.id) is False
        db.rollback()
    assert sc.post("/strata/v1/invitations/accept", json={"token": token_of(res)}, headers=s).status_code == 200


# ---- TM-TEAM-2: an invitation used by a different email (account takeover via invite) ---------------------

def test_tm_team_2_the_link_works_only_for_the_invited_address(sc, sapp, team):
    oid = team["oid"]
    res = invite(sc, team["s"], oid, "victim@example.com", "admin")["results"][0]
    thief = account(sc, "thief@example.com")
    r = sc.post("/strata/v1/invitations/accept", json={"token": token_of(res)}, headers=thief)
    assert r.status_code == 403 and r.json()["error"]["details"]["invited_email"] == "victim@example.com"
    assert sc.get("/strata/v1/me", headers=thief).json()["organizations"] == []
    assert _audit(sapp, "team.invite_accept", reason="email_mismatch")
    # Still usable by the right person.
    assert sc.post("/strata/v1/invitations/lookup", json={"token": token_of(res)}).status_code == 200


def test_tm_team_2_an_invite_never_resets_an_existing_accounts_password(sc, sapp, team):
    account(sc, "has@example.com")
    res = invite(sc, team["s"], team["oid"], "has@example.com")["results"][0]
    r = sc.post("/strata/v1/invitations/signup", json={"token": token_of(res), "password": "attacker-pass"})
    assert r.status_code == 409
    assert sc.post("/strata/v1/signin", json={"email": "has@example.com", "password": "attacker-pass"}).status_code == 401
    assert sc.post("/strata/v1/signin", json={"email": "has@example.com", "password": PW}).status_code == 200


def test_tm_team_2_a_squatters_pending_sign_up_is_claimed_by_the_invitee(sc, sapp, team):
    """A stranger's unconfirmed sign-up with the invited address: the invitee (who has the mailbox)
    claims it with their own password; the stranger's password and links stop working."""
    r = sc.post("/strata/v1/signup", json={"email": "inv@example.com", "password": "squatter-pass"})
    squat_link = r.json()["delivery"]["link"].split("token=")[1]
    res = invite(sc, team["s"], team["oid"], "inv@example.com")["results"][0]
    r = sc.post("/strata/v1/invitations/signup", json={"token": token_of(res), "password": "invitee-pass"})
    assert r.status_code == 200
    assert sc.post("/strata/v1/signin", json={"email": "inv@example.com", "password": "squatter-pass"}).status_code == 401
    assert sc.post("/strata/v1/verify", json={"token": squat_link, "password": "squatter-pass"}).status_code == 422
    assert sc.post("/strata/v1/signin", json={"email": "inv@example.com", "password": "invitee-pass"}).status_code == 200


# ---- TM-TEAM-3: privilege escalation -------------------------------------------------------------------------

def test_tm_team_3_an_administrator_never_reaches_owner(sc, sapp, team):
    oid = team["oid"]
    a = join(sc, team["s"], oid, "adm@example.com", "admin")
    owner_id, adm_id = acct_id(sc, a, oid, "owner@example.com"), acct_id(sc, a, oid, "adm@example.com")
    # Not by inviting an owner (an alt address of theirs, say)...
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": "alt@example.com", "role": "owner"}, headers=a)
    assert r.status_code == 403
    # ... nor by promoting themselves or anyone else ...
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{adm_id}", json={"role": "owner"}, headers=a).status_code == 403
    d = join(sc, a, oid, "d@example.com", "developer")
    d_id = acct_id(sc, a, oid, "d@example.com")
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{d_id}", json={"role": "owner"}, headers=a).status_code == 403
    # ... nor by demoting or removing an owner ...
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{owner_id}", json={"role": "read_only"}, headers=a).status_code == 403
    assert sc.delete(f"/strata/v1/orgs/{oid}/members/{owner_id}", headers=a).status_code == 403
    # ... nor through /v1 with their org token.
    ha = bearer(org_token(sc, a, oid)["token"])
    r = sc.post(f"/v1/tenants/{oid}/members", json={"email": "x@example.com", "name": "x", "role": "owner"}, headers=ha)
    assert r.status_code == 403
    assert [m["role"] for m in members(sc, a, oid)["items"]] == ["owner", "admin", "developer"]
    # A developer or read-only member manages nothing, themselves included.
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{d_id}", json={"role": "admin"}, headers=d).status_code == 403
    assert sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": "y@example.com"}, headers=d).status_code == 403
    assert sc.get(f"/strata/v1/orgs/{oid}/invitations", headers=d).status_code == 403
    assert sc.delete(f"/strata/v1/orgs/{oid}/members/{adm_id}", headers=d).status_code == 403


def test_tm_team_3_a_demotion_drops_every_wider_grant(sc, sapp, team):
    oid, pid = team["oid"], team["pid"]
    join(sc, team["s"], oid, "eve@example.com", "developer")
    eve = principal_of(sapp, oid, "eve@example.com")
    # A project-level owner grant made through /v1 ...
    r = sc.post(f"/v1/projects/{pid}/grants", json={"principal_id": eve, "role": "owner"}, headers=team["h"])
    assert r.status_code == 201, r.text
    from control_plane.authz import OWNER, VIEWER

    assert level(sapp, eve, oid, pid) == OWNER
    eid = acct_id(sc, team["s"], oid, "eve@example.com")
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{eid}", json={"role": "read_only"}, headers=team["s"]).status_code == 200
    # ... doesn't survive becoming read-only.
    assert level(sapp, eve, oid, pid) == VIEWER
    assert _audit(sapp, "team.role_change", role="read_only", old_role="developer")


def test_tm_team_3_an_invitation_is_only_as_good_as_its_inviter_is_now(sc, sapp, team):
    """An administrator invites an address of their own as administrator, and is then demoted or
    removed: the pending invitation doesn't bring them back."""
    oid = team["oid"]
    a = join(sc, team["s"], oid, "adm@example.com", "admin")
    tok1 = token_of(invite(sc, a, oid, "alt1@example.com", "admin")["results"][0])
    tok2 = token_of(invite(sc, a, oid, "alt2@example.com", "developer")["results"][0])
    aid = acct_id(sc, team["s"], oid, "adm@example.com")
    # Revoked when the inviter is demoted below administrator ...
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{aid}", json={"role": "developer"}, headers=team["s"]).status_code == 200
    assert sc.post("/strata/v1/invitations/signup", json={"token": tok1, "password": PW}).status_code == 422
    assert sc.post("/strata/v1/invitations/signup", json={"token": tok2, "password": PW}).status_code == 422
    # ... and checked when used, whatever happened in between.
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{aid}", json={"role": "admin"}, headers=team["s"]).status_code == 200
    tok3 = token_of(invite(sc, a, oid, "alt3@example.com", "admin")["results"][0])
    from control_plane.models import StrataMembership

    with _db(sapp) as db:  # a direct demotion that didn't go through the API
        db.scalars(select(StrataMembership).where(StrataMembership.account_id == aid)).one().role = "read_only"
        db.commit()
    assert sc.post("/strata/v1/invitations/signup", json={"token": tok3, "password": PW}).status_code == 422


# ---- TM-TEAM-4: last-owner lockout ----------------------------------------------------------------------------

def test_tm_team_4_the_last_owner_stays(sc, sapp, team):
    oid, s = team["oid"], team["s"]
    me = acct_id(sc, s, oid, "owner@example.com")
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{me}", json={"role": "admin"}, headers=s).status_code == 409
    assert sc.delete(f"/strata/v1/orgs/{oid}/members/{me}", headers=s).status_code == 409
    assert sc.post(f"/strata/v1/orgs/{oid}/leave", headers=s).status_code == 409
    # With a second owner, either may step down or leave, but not both.
    s2 = join(sc, s, oid, "co@example.com", "owner")
    co = acct_id(sc, s, oid, "co@example.com")
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{me}", json={"role": "developer"}, headers=s).status_code == 200
    assert sc.post(f"/strata/v1/orgs/{oid}/leave", headers=s2).status_code == 409
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{co}", json={"role": "admin"}, headers=s2).status_code == 409
    assert [m["role"] for m in members(sc, s2, oid)["items"]] == ["developer", "owner"]


def test_tm_team_4_owner_changes_lock_the_memberships(sc, sapp, team, monkeypatch):
    """Two owners demoting each other at once would leave none: the check runs on rows locked
    (SELECT ... FOR UPDATE) until commit."""
    seen = []
    real = T._locked_members

    def spy(db, tenant_id):
        rows = real(db, tenant_id)
        seen.append(tenant_id)
        return rows

    monkeypatch.setattr(T, "_locked_members", spy)
    s = team["s"]
    join(sc, s, team["oid"], "co@example.com", "owner")
    co = acct_id(sc, s, team["oid"], "co@example.com")
    assert sc.patch(f"/strata/v1/orgs/{team['oid']}/members/{co}", json={"role": "admin"}, headers=s).status_code == 200
    assert seen == [team["oid"]]
    from sqlalchemy.dialects import postgresql

    stmt = select(T.StrataMembership).where(T.StrataMembership.tenant_id == "t").with_for_update()
    assert "FOR UPDATE" in str(stmt.compile(dialect=postgresql.dialect()))


# ---- TM-TEAM-5: a removed member keeps no access -----------------------------------------------------------------

def test_tm_team_5_removing_a_member_ends_every_credential_they_hold(sc, sapp, team):
    from control_plane.models import Delegation, Principal, StrataAgentToken

    oid, pid = team["oid"], team["pid"]
    d = join(sc, team["s"], oid, "gone@example.com", "admin")
    t = org_token(sc, d, oid)
    hd = bearer(t["token"])
    assert sc.get(f"/v1/projects/{pid}", headers=hd).status_code == 200
    a = sc.post(f"/strata/v1/projects/{pid}/agents", json={"name": "bot", "mode": "read_write"}, headers=hd)
    assert a.status_code == 201, a.text
    a = a.json()
    mcp = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert sc.post(f"/p/{pid}/mcp", json=mcp, headers=bearer(a["token"])).status_code == 200
    pending = token_of(invite(sc, d, oid, "friend@example.com", "developer")["results"][0])
    gid = acct_id(sc, team["s"], oid, "gone@example.com")
    assert sc.delete(f"/strata/v1/orgs/{oid}/members/{gid}", headers=team["s"]).status_code == 200
    # The org token, a new org token, the agent token (MCP), and the invitation they sent: all gone.
    assert sc.get(f"/v1/projects/{pid}", headers=hd).status_code == 401
    assert sc.post(f"/strata/v1/orgs/{oid}/token", headers=d).status_code == 404
    assert sc.post(f"/p/{pid}/mcp", json=mcp, headers=bearer(a["token"])).status_code == 401
    assert sc.post("/strata/v1/invitations/lookup", json={"token": pending}).status_code == 422
    assert sc.get(f"/strata/v1/orgs/{oid}/members", headers=d).status_code == 404
    assert sc.get("/strata/v1/me", headers=d).json()["organizations"] == []
    with _db(sapp) as db:
        tok = db.get(StrataAgentToken, a["id"])
        assert tok.revoked_at is not None and db.get(Delegation, tok.delegation_id).revoked_at is not None
        assert db.get(Principal, tok.person_id).status == "disabled"
    listed = sc.get(f"/strata/v1/projects/{pid}/agents", headers=team["h"]).json()["items"]
    assert [x["state"] for x in listed] == ["revoked"]
    assert _audit(sapp, "team.member_remove", member=gid)
    # Their account itself is untouched; invited again, they come back with a fresh identity.
    assert sc.get("/strata/v1/me", headers=d).status_code == 200
    res = invite(sc, team["s"], oid, "gone@example.com", "read_only")["results"][0]
    assert sc.post("/strata/v1/invitations/accept", json={"token": token_of(res)}, headers=d).status_code == 200
    h2 = bearer(org_token(sc, d, oid)["token"])
    assert sc.get(f"/v1/projects/{pid}", headers=h2).status_code == 200
    assert sc.post(f"/p/{pid}/mcp", json=mcp, headers=bearer(a["token"])).status_code == 401


def test_tm_team_5_leaving_and_demotion_end_access_too(sc, sapp, team):
    oid, pid = team["oid"], team["pid"]
    d = join(sc, team["s"], oid, "dev@example.com", "developer")
    hd = bearer(org_token(sc, d, oid)["token"])
    a = sc.post(f"/strata/v1/projects/{pid}/agents", json={"name": "bot"}, headers=hd).json()
    mcp = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert sc.post(f"/p/{pid}/mcp", json=mcp, headers=bearer(a["token"])).status_code == 200
    did = acct_id(sc, team["s"], oid, "dev@example.com")
    # Read-only now: an agent acts only for someone who can still edit, and the org token is renewed.
    assert sc.patch(f"/strata/v1/orgs/{oid}/members/{did}", json={"role": "read_only"}, headers=team["s"]).status_code == 200
    assert sc.post(f"/p/{pid}/mcp", json=mcp, headers=bearer(a["token"])).status_code == 401
    assert sc.get(f"/v1/projects/{pid}", headers=hd).status_code == 401
    hd = bearer(org_token(sc, d, oid)["token"])
    assert sc.post(f"/strata/v1/orgs/{oid}/leave", headers=d).status_code == 200
    assert sc.get(f"/v1/projects/{pid}", headers=hd).status_code == 401
    assert sc.get("/strata/v1/me", headers=d).json()["organizations"] == []
    assert _audit(sapp, "team.leave")


# ---- TM-TEAM-6: enumeration ---------------------------------------------------------------------------------------

def test_tm_team_6_inviting_doesnt_say_whether_an_address_has_an_account(settings, monkeypatch):
    sent = []
    import control_plane.mail as mail

    monkeypatch.setattr(mail, "send", lambda settings, msg: sent.append(msg))
    app = create_app(dataclasses.replace(settings, smtp_host="smtp.internal", public_url="https://strata.example",
                                         strata_show_links=False))
    with TestClient(app) as c:
        s = account_mailed(c, sent)
        account_mailed(c, sent, "known@example.com")
        o, _, _ = org(c, s)
        n = len(sent)

        def shape(email):
            r = c.post(f"/strata/v1/orgs/{o['id']}/invitations", json={"emails": email}, headers=s)
            body = r.json()
            body["results"][0].pop("id")
            return r.status_code, json.dumps(body).replace(email, "X")

        assert shape("known@example.com") == shape("unknown@example.com")
        mails = sent[n:]
        norm = [re.sub(r"token=\S+", "token=T", m.get_content()).replace(m["To"], "X") for m in mails]
        assert len(mails) == 2 and norm[0] == norm[1] and mails[0]["Subject"] == mails[1]["Subject"]


# ---- TM-TEAM-7: invite spam and abuse -------------------------------------------------------------------------------

def test_tm_team_7_limits_per_request_pending_and_per_day(sc, sapp, team, monkeypatch):
    oid, s = team["oid"], team["s"]
    many = ", ".join(f"p{i}@example.com" for i in range(51))
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": many}, headers=s)
    assert r.status_code == 422 and "50" in r.json()["error"]["message"]
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": [f"q{i}@x.io" for i in range(51)]}, headers=s)
    assert r.status_code == 422
    assert sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": "nope, a@b.io"}, headers=s).status_code == 422
    monkeypatch.setattr(T, "MAX_PENDING", 3)
    invite(sc, s, oid, "a1@x.io, a2@x.io")
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": "a3@x.io, a4@x.io"}, headers=s)
    assert r.status_code == 409 and "pending" in r.json()["error"]["message"]
    monkeypatch.setattr(T, "MAX_PENDING", 200)
    monkeypatch.setattr(T, "INVITES_PER_DAY", 4)
    invite(sc, s, oid, "a3@x.io, a4@x.io")
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": "a5@x.io"}, headers=s)
    assert r.status_code == 429
    clock.advance(86400 + 1)
    invite(sc, s, oid, "a5@x.io")
    # Resends: once a minute, five sends in all.
    iid = sc.get(f"/strata/v1/orgs/{oid}/invitations", headers=s).json()["items"][0]["id"]
    monkeypatch.setattr(T, "INVITES_PER_DAY", 200)
    for _ in range(4):
        clock.advance(61)
        assert sc.post(f"/strata/v1/orgs/{oid}/invitations/{iid}/resend", headers=s).status_code == 200
    clock.advance(61)
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations/{iid}/resend", headers=s)
    assert r.status_code == 409 and "5 times" in r.json()["error"]["message"]


def test_tm_team_7_only_confirmed_managers_invite(sc, sapp, team):
    r = sc.post("/strata/v1/signup", json={"email": "pending@example.com", "password": PW})
    assert r.status_code == 202
    r = sc.post(f"/strata/v1/orgs/{team['oid']}/invitations", json={"emails": "v@x.io"}, headers=bearer("sts_nope"))
    assert r.status_code == 401
    stranger = account(sc, "stranger@example.com")
    r = sc.post(f"/strata/v1/orgs/{team['oid']}/invitations", json={"emails": "v@x.io"}, headers=stranger)
    assert r.status_code == 404  # not a member: the organization isn't even confirmed to exist


# ---- TM-TEAM-8: CSRF on accept (and the switch-account guard) ---------------------------------------------------------

def test_tm_team_8_joining_needs_an_explicit_authenticated_request(sc, sapp, team):
    res = invite(sc, team["s"], team["oid"], "carol@example.com")["results"][0]
    s = account(sc, "carol@example.com")
    # Looking the link up (what opening the page does) joins nothing, even signed in as the invitee.
    assert sc.post("/strata/v1/invitations/lookup", json={"token": token_of(res)}, headers=s).status_code == 200
    assert sc.get("/strata/v1/me", headers=s).json()["organizations"] == []
    # Accepting takes the session as a bearer token (never a cookie a cross-site form could send).
    assert sc.post("/strata/v1/invitations/accept", json={"token": token_of(res)}).status_code == 401
    r = sc.post("/strata/v1/invitations/accept", content=f"token={token_of(res)}",
                headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code in (401, 422)
    assert sc.post("/strata/v1/invitations/accept", json={"token": token_of(res)}, headers=s).status_code == 200


def test_tm_team_8_the_invite_page_asks_before_switching_accounts():
    """The dashboard never accepts or switches by itself: accepting is a click, and a session for
    another address is shown, with a sign-out button, as for confirmation links."""
    from pathlib import Path

    js = (Path(T.__file__).parent / "static" / "app.js").read_text()
    page = js[js.index("async function rInvite("):]
    page = page[:page.index("\n  }\n") + 4]
    assert "You are signed in as " in page and "Sign out and continue" in page and "invite-switch" in page
    accept_call = page.index("'/invitations/accept'")
    assert page.rfind("addEventListener('click'", 0, accept_call) > page.rfind("if (S.token && inv.signed_in_as && inv.email_matches)", 0, accept_call)
    assert "history.replaceState(null, '', '/dashboard/invite')" in page  # the token leaves the address bar
    assert "innerHTML" not in js[js.index("async function rTeam("):js.index("async function rInvite(")]


# ---- "Require MFA" -------------------------------------------------------------------------------------------------

def test_a_new_member_of_an_mfa_org_must_enrol_before_getting_an_org_token(sc, sapp, team):
    oid, s = team["oid"], team["s"]
    a = join(sc, s, oid, "adm@example.com", "admin")
    enrol(sc, s)
    assert sc.patch(f"/strata/v1/orgs/{oid}/settings", json={"require_mfa": True}, headers=s).status_code == 200
    # An administrator without MFA can't manage the team either.
    assert sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": "z@x.io"}, headers=a).status_code == 403
    res = invite(sc, s, oid, "newmfa@example.com")["results"][0]
    r = sc.post("/strata/v1/invitations/signup", json={"token": token_of(res), "password": PW})
    assert r.status_code == 200 and r.json()["organization"]["mfa_blocked"]
    n = bearer(r.json()["session"])
    r = sc.post(f"/strata/v1/orgs/{oid}/token", headers=n)
    assert r.status_code == 403 and r.json()["error"]["details"]["mfa_enrollment_required"]
    enrol(sc, n)
    assert sc.post(f"/strata/v1/orgs/{oid}/token", headers=n).status_code == 200
    assert {m["email"]: m["mfa"] for m in members(sc, n, oid)["items"]} == {
        "owner@example.com": True, "adm@example.com": False, "newmfa@example.com": True}


def test_invitations_live_in_tier_0():
    from control_plane.tiers import STORES

    assert STORES["strata_invitations"].tier == 0


def test_every_tm_team_row_names_tests_that_exist():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    tm = (root / "docs" / "threat-model.md").read_text()
    rows = [ln for ln in tm.splitlines() if ln.startswith("| TM-TEAM-")]
    assert [r.split("|")[1].strip() for r in rows] == [f"TM-TEAM-{i}" for i in range(1, 9)]
    here = Path(__file__).read_text()
    for r in rows:
        names = re.findall(r"`(test_[a-z0-9_]+)`", r)
        assert names and all(f"def {n}(" in here for n in names), r
