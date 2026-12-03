"""An organization's team: members, their roles, and invitations (the console's Team page).

Roles, and what each is in the control plane's authorization (control_plane/authz.py):

  owner      tenant role `owner`: everything, including the organization's settings ("Require
             MFA"), deleting the organization (`/v1 ...:offboard`), and making, demoting or
             removing owners.
  admin      tenant role `admin`: owner-level access to every project (create and delete projects,
             keys, agents, billing and usage, audit log) and managing the team: inviting people,
             changing roles, removing members. Never anything about owners: an administrator
             can't invite or promote anyone to owner (themselves included), and can't change or
             remove an owner. Nor the organization's settings, nor deleting it (owner-only, as before).
  developer  tenant role `member` plus `editor` on the organization's workspace: create and work
             on projects (SQL, tables, storage, agent tokens), not delete them or manage the team.
  read_only  tenant role `member` plus `viewer` on the organization's workspace: see projects
             and their data, change nothing. Agent tokens they made stop working (an agent acts
             only for a person who can still edit the project).

Every organization keeps at least one owner: the last owner can't be demoted, removed, or leave.
The organization's IAM policies bind these changes as they bind /v1's (strata:ManageMembers, and
strata:ManageOwners for anything that makes or unmakes an owner): an explicit Deny, a guardrail or
a permissions boundary refuses them here too, after the role checks (`_iam`).
Changes that could race (two owners demoting each other) lock the organization's memberships first.

Invitations. An owner or administrator invites up to 50 addresses at once, with one role. Each
invitation is a single-use link (256 bits, stored as SHA-256) that expires after 7 days, mailed
the way confirmation links are (CP_PUBLIC_URL only; shown in the reply in show-links mode). The
reply is the same whether or not an address has a Strata account. Limits: 200 pending invitations
per organization, 200 invitation emails per organization per day, a resend at most once a minute
and five sends per invitation. Accepting needs a session whose (verified) email is the invited
address, case aside, or a new account made with the link (the link proves the mailbox; a password
is chosen as at sign-up). The inviter must still be allowed to grant that role when it is used;
a role change revokes the pending invitations its member may no longer grant, so none is left
listed as pending with a link that fails. An address has one invitation at a time: inviting it
again refreshes its latest one (expired or not), never adds a second.

Removing a member (or a member leaving) ends their access to the organization at once: the
membership goes, their principal in the tenant is disabled (so every credential it holds, org
tokens included, fails at its next use), their delegations and agent tokens for the organization
are revoked, and the invitations they sent and that are still pending are revoked. Their Strata
account and sessions remain: the account is theirs, and may belong to other organizations.
"""
from __future__ import annotations

import logging
import re
import secrets
from datetime import timedelta
from email.message import EmailMessage
from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update

from .. import clock, errors
from ..api.deps import DB
from ..crypto import sha256
from ..models import (AuditEvent, Credential, Delegation, Principal, RoleBinding, StrataAccount, StrataAgentToken,
                      StrataInvitation, StrataMembership, Tenant, Workspace)
from . import accounts as A
from .tokens import hash_password

router = APIRouter(prefix="/strata/v1", tags=["strata"])
log = logging.getLogger("control_plane.strata.team")

ROLES = ("owner", "admin", "developer", "read_only")
ROLE_LABELS = {"owner": "Owner", "admin": "Administrator", "developer": "Developer", "read_only": "Read-only"}
TENANT_ROLE = {"owner": "owner", "admin": "admin", "developer": "member", "read_only": "member"}
WORKSPACE_ROLE = {"developer": "editor", "read_only": "viewer"}
MANAGERS = ("owner", "admin")
Role = Literal["owner", "admin", "developer", "read_only"]

INVITE_TTL = timedelta(days=7)
MAX_PER_REQUEST = 50
MAX_PENDING = 200
INVITES_PER_DAY = 200
RESEND_AFTER = timedelta(seconds=60)
MAX_SENDS = 5
_EMAIL = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


# ---- roles in the control plane ---------------------------------------------------------------------

def main_workspace(db, tenant_id: str) -> Workspace | None:
    """The organization's workspace: where the console creates projects (its first default one)."""
    return db.scalars(select(Workspace).where(Workspace.tenant_id == tenant_id, Workspace.is_default.is_(True))
                      .order_by(Workspace.created_at, Workspace.id)).first()


def apply_role(db, tenant_id: str, principal_id: str, role: str, by: str | None) -> None:
    """Make the principal's role bindings exactly what `role` means. Narrower grants (on a workspace
    or a project) are reset too: a member demoted to read-only keeps no editor or owner grant
    from before (TM-TEAM-3)."""
    from ..api.tenancy import _bind

    _bind(db, tenant_id, principal_id, "tenant", tenant_id, TENANT_ROLE[role], by)
    db.execute(delete(RoleBinding).where(RoleBinding.principal_id == principal_id,
                                         RoleBinding.scope_type.in_(("workspace", "project")))
               .execution_options(synchronize_session=False))
    if role in WORKSPACE_ROLE:
        ws = main_workspace(db, tenant_id)
        if ws is not None:
            db.add(RoleBinding(tenant_id=tenant_id, principal_id=principal_id, scope_type="workspace",
                               scope_id=ws.id, role=WORKSPACE_ROLE[role], granted_by=by))


def _join(db, acc: StrataAccount, tenant_id: str, role: str, by: str | None) -> StrataMembership:
    user = Principal(tenant_id=tenant_id, kind="user", name=acc.email.split("@")[0][:200], email=acc.email,
                     auth_source="email")
    db.add(user)
    db.flush()
    apply_role(db, tenant_id, user.id, role, by)
    m = StrataMembership(account_id=acc.id, tenant_id=tenant_id, principal_id=user.id, role=role, profile={})
    db.add(m)
    db.flush()
    return m


def detach(db, m: StrataMembership) -> None:
    """End a membership and everything it lets its person do in the organization (TM-TEAM-5)."""
    now = clock.now()
    p = db.get(Principal, m.principal_id)
    if p is not None:
        p.status = "disabled"
    db.execute(update(Credential).where(Credential.principal_id == m.principal_id, Credential.revoked_at.is_(None))
               .values(revoked_at=now).execution_options(synchronize_session=False))
    db.execute(update(Delegation).where(Delegation.person_id == m.principal_id, Delegation.revoked_at.is_(None))
               .values(revoked_at=now).execution_options(synchronize_session=False))
    db.execute(update(StrataAgentToken).where(StrataAgentToken.person_id == m.principal_id,
                                              StrataAgentToken.revoked_at.is_(None))
               .values(revoked_at=now).execution_options(synchronize_session=False))
    db.execute(delete(RoleBinding).where(RoleBinding.principal_id == m.principal_id)
               .execution_options(synchronize_session=False))
    db.execute(update(StrataInvitation).where(StrataInvitation.tenant_id == m.tenant_id,
                                              StrataInvitation.invited_by == m.account_id,
                                              StrataInvitation.accepted_at.is_(None),
                                              StrataInvitation.revoked_at.is_(None))
               .values(revoked_at=now).execution_options(synchronize_session=False))
    db.delete(m)


# ---- who may do what ----------------------------------------------------------------------------------

def _member(db, authorization: str | None, tenant_id: str) -> tuple[StrataAccount, StrataMembership]:
    acc = A.current_account(db, authorization)
    m = A._membership(db, acc, tenant_id)  # 404 unless the member's principal is active
    t = db.get(Tenant, tenant_id)
    if t is None or t.state in ("offboarding", "deleted"):
        raise errors.NotFound("organization not found")
    # "Require MFA for members" holds here too: no team page, no invitations, without it.
    A.require_member_mfa(db, tenant_id, m.principal_id)
    return acc, m


def _manager(db, authorization: str | None, tenant_id: str) -> tuple[StrataAccount, StrataMembership]:
    acc, m = _member(db, authorization, tenant_id)
    if m.role not in MANAGERS:
        raise errors.Forbidden("only an owner or an administrator can manage the team",
                               next_step="Ask an owner of the organization.")
    return acc, m


def _iam(db, request: Request, authorization: str | None, m: StrataMembership, *checks: str) -> None:
    """IAM policies and guardrails bind the Team page as they bind /v1's member routes: each change
    is the control-plane check /v1 makes for it (member.invite, member.change_role and member.remove:
    strata:ManageMembers; member.add_owner and member.remove_owner: strata:ManageOwners), decided
    for the session's member (accounts.iam_check_member). An explicit Deny, a guardrail or a
    permissions boundary refuses it (403, audited), after the role checks below have passed."""
    for check in checks:
        A.iam_check_member(db, request, authorization, m, check)


def _may_grant(actor_role: str, role: str) -> bool:
    return actor_role == "owner" or (actor_role == "admin" and role != "owner")


def _locked_members(db, tenant_id: str) -> list[StrataMembership]:
    """The organization's memberships, locked until commit (Postgres), so two changes that each
    leave one owner can't both pass and leave none."""
    return list(db.scalars(select(StrataMembership).where(StrataMembership.tenant_id == tenant_id)
                           .order_by(StrataMembership.id).with_for_update()))


def _owners(members: list[StrataMembership]) -> int:
    return sum(1 for x in members if x.role == "owner")


def _last_owner() -> errors.Conflict:
    return errors.Conflict("an organization needs at least one owner",
                           next_step="Make another member an owner first.")


def _audit(db, request: Request, acc: StrataAccount, action: str, tenant_id: str, *, result: str = "ok", **details):
    A._audit(db, request, acc.id, action, tenant_id=tenant_id, result=result, **details)


# ---- members ------------------------------------------------------------------------------------------

def _member_view(db, m: StrataMembership, acc: StrataAccount, me: StrataAccount) -> dict:
    return {"account_id": acc.id, "email": acc.email, "role": m.role, "role_label": ROLE_LABELS.get(m.role, m.role),
            "mfa": A.mfa_enabled(db, acc.id), "you": acc.id == me.id, "joined_at": m.created_at.isoformat()}


@router.get("/orgs/{tenant_id}/members")
def list_members(tenant_id: str, db: DB, authorization: A.Auth = None):
    """Everyone in the organization, with their role and whether two-factor sign-in is on (an
    authenticator app or a passkey). Every member may see the team; only owners and
    administrators may change it."""
    me, mine = _member(db, authorization, tenant_id)
    rows = db.execute(select(StrataMembership, StrataAccount)
                      .join(StrataAccount, StrataAccount.id == StrataMembership.account_id)
                      .where(StrataMembership.tenant_id == tenant_id).order_by(StrataMembership.created_at)).all()
    return {"items": [_member_view(db, m, a, me) for m, a in rows], "role": mine.role,
            "can_manage": mine.role in MANAGERS,
            "grantable_roles": [r for r in ROLES if _may_grant(mine.role, r)] if mine.role in MANAGERS else [],
            "roles": [{"id": r, "label": ROLE_LABELS[r]} for r in ROLES]}


class RoleIn(BaseModel):
    role: Role


@router.patch("/orgs/{tenant_id}/members/{account_id}")
def change_role(tenant_id: str, account_id: str, body: RoleIn, request: Request, db: DB, authorization: A.Auth = None):
    """Change a member's role. Owners may make any change; administrators never touch owners nor
    make anyone (themselves included) an owner. The last owner keeps the role."""
    acc, mine = _manager(db, authorization, tenant_id)
    members = _locked_members(db, tenant_id)
    mine = next((x for x in members if x.account_id == acc.id), None)
    target = next((x for x in members if x.account_id == account_id), None)
    if mine is None or mine.role not in MANAGERS:
        raise errors.Forbidden("only an owner or an administrator can manage the team")
    if target is None:
        raise errors.NotFound("member not found")
    if mine.role != "owner" and (target.role == "owner" or body.role == "owner"):
        _audit(db, request, acc, "team.role_change", tenant_id, result="denied", member=account_id, role=body.role)
        db.commit()
        raise errors.Forbidden("only an owner can make someone an owner, or change an owner's role",
                               next_step="Ask an owner of the organization.")
    _iam(db, request, authorization, mine, "member.change_role",
         *(["member.remove_owner"] if target.role == "owner" and body.role != "owner" else []),
         *(["member.add_owner"] if body.role == "owner" and target.role != "owner" else []))
    if target.role == body.role:
        return {"account_id": account_id, "role": target.role, "changed": False}
    if target.role == "owner" and _owners(members) <= 1:
        raise _last_owner()
    old, target.role = target.role, body.role
    apply_role(db, tenant_id, target.principal_id, body.role, mine.principal_id)
    # Invitations they sent can't grant more than they now may: those end now, rather than staying
    # listed as pending with a link that fails when used (an owner made an administrator keeps
    # their pending developer invitations, not their owner ones).
    beyond = [r for r in ROLES if not _may_grant(body.role, r)]
    if beyond:
        db.execute(update(StrataInvitation).where(StrataInvitation.tenant_id == tenant_id,
                                                  StrataInvitation.invited_by == account_id,
                                                  StrataInvitation.role.in_(beyond),
                                                  StrataInvitation.accepted_at.is_(None),
                                                  StrataInvitation.revoked_at.is_(None))
                   .values(revoked_at=clock.now()).execution_options(synchronize_session=False))
    A._revoke_org_tokens(db, account_id, tenant_id)  # the next org token carries the new role
    _audit(db, request, acc, "team.role_change", tenant_id, member=account_id, old_role=old, role=body.role)
    db.commit()
    return {"account_id": account_id, "role": body.role, "changed": True}


@router.delete("/orgs/{tenant_id}/members/{account_id}")
def remove_member(tenant_id: str, account_id: str, request: Request, db: DB, authorization: A.Auth = None):
    """Remove a member: their access to the organization ends at once (see `detach`)."""
    acc, _ = _manager(db, authorization, tenant_id)
    members = _locked_members(db, tenant_id)
    mine = next((x for x in members if x.account_id == acc.id), None)
    target = next((x for x in members if x.account_id == account_id), None)
    if mine is None or mine.role not in MANAGERS:
        raise errors.Forbidden("only an owner or an administrator can manage the team")
    if target is None:
        raise errors.NotFound("member not found")
    if target.role == "owner" and mine.role != "owner":
        _audit(db, request, acc, "team.member_remove", tenant_id, result="denied", member=account_id)
        db.commit()
        raise errors.Forbidden("only an owner can remove an owner", next_step="Ask an owner of the organization.")
    _iam(db, request, authorization, mine, "member.remove", *(["member.remove_owner"] if target.role == "owner" else []))
    if target.role == "owner" and _owners(members) <= 1:
        raise _last_owner()
    detach(db, target)
    _audit(db, request, acc, "team.member_remove", tenant_id, member=account_id, role=target.role)
    db.commit()
    return {"removed": True, "account_id": account_id}


@router.post("/orgs/{tenant_id}/leave")
def leave(tenant_id: str, request: Request, db: DB, authorization: A.Auth = None):
    """Leave the organization. The last owner can't: make someone else an owner first."""
    acc = A.current_account(db, authorization)
    A._membership(db, acc, tenant_id)
    members = _locked_members(db, tenant_id)
    mine = next((x for x in members if x.account_id == acc.id), None)
    if mine is None:
        raise errors.NotFound("organization not found")
    if mine.role == "owner" and _owners(members) <= 1:
        raise _last_owner()
    detach(db, mine)
    _audit(db, request, acc, "team.leave", tenant_id, role=mine.role)
    db.commit()
    return {"left": True}


# ---- invitations: the organization's side ---------------------------------------------------------------

def _pending(q):
    return q.where(StrataInvitation.accepted_at.is_(None), StrataInvitation.revoked_at.is_(None),
                   StrataInvitation.expires_at > clock.now())


def _invitation_view(inv: StrataInvitation, inviters: dict) -> dict:
    state = ("accepted" if inv.accepted_at else "revoked" if inv.revoked_at
             else "expired" if inv.expires_at <= clock.now() else "pending")
    return {"id": inv.id, "email": inv.email, "role": inv.role, "role_label": ROLE_LABELS.get(inv.role, inv.role),
            "state": state, "invited_by": inviters.get(inv.invited_by), "created_at": inv.created_at.isoformat(),
            "last_sent_at": inv.last_sent_at.isoformat(), "expires_at": inv.expires_at.isoformat(), "sends": inv.sends}


def _inviters(db, invs) -> dict:
    ids = {i.invited_by for i in invs}
    return {a.id: a.email for a in db.scalars(select(StrataAccount).where(StrataAccount.id.in_(ids)))} if ids else {}


def parse_emails(raw) -> tuple[list[str], list[str]]:
    """Addresses from a list, or from text separated by commas, semicolons, spaces or new lines:
    (valid ones, lower-cased and without repeats, in order; invalid ones)."""
    parts = raw if isinstance(raw, list) else re.split(r"[,;\s]+", raw or "")
    good, bad, seen = [], [], set()
    for p in parts:
        e = str(p).strip().strip("<>").lower()
        if not e:
            continue
        if len(e) > 200 or not _EMAIL.match(e):
            bad.append(str(p).strip()[:200])
        elif e not in seen:
            seen.add(e)
            good.append(e)
    return good, bad


def _sent_today(db, tenant_id: str) -> int:
    return db.scalar(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.tenant_id == tenant_id, AuditEvent.action.in_(("team.invite", "team.invite_resend")),
        AuditEvent.result == "ok", AuditEvent.created_at >= clock.now() - timedelta(days=1))) or 0


def _daily_limit() -> errors.Throttled:
    return errors.Throttled(f"an organization can send at most {INVITES_PER_DAY} invitations a day",
                            next_step="Try again tomorrow.", retry_after=3600)


def _new_token(inv: StrataInvitation) -> str:
    token = "inv_" + secrets.token_urlsafe(32)
    inv.token_hash = sha256(token)
    return token


def _deliver(request: Request, to: str, token: str, *, org: str, inviter: str, role: str) -> dict:
    """Mail an invitation, as confirmation links are mailed (accounts._send_link): a mailed link is
    built only from CP_PUBLIC_URL; show-links mode returns it for the reply instead. What this
    returns never depends on whether the address has an account."""
    p = A._p(request)
    days = INVITE_TTL.days
    if p.settings.smtp_host:
        base = A._link_base(request, mailed=True)
        if base is None:
            log.error("invitation not sent: CP_SMTP_HOST is set but CP_PUBLIC_URL is not, and an emailed link is "
                      "never built from the request's Host header.")
            return {"sent": False}
        link = f"{base}/dashboard/invite?token={token}"
        msg = EmailMessage()
        msg["From"], msg["To"] = p.settings.smtp_from, to
        msg["Subject"] = "You're invited to join an organization on Strata"
        msg.set_content(f"{inviter} invited you to join the organization \"{org}\" on Strata as "
                        f"{ROLE_LABELS[role]}.\n\nAccept the invitation:\n\n{link}\n\nThe link works once and expires "
                        f"in {days} days. Sign in (or create your account) with {to}, the address this was sent to.\n\n"
                        "If you don't know who sent this, ignore this email.")
        from ..mail import MailError, also_show_links, send

        try:
            send(p.settings, msg)
        except MailError:
            log.exception("invitation email failed")
            return {"sent": False}
        if also_show_links(p.settings):
            return {"sent": True, "link": link, "expires_in_s": int(INVITE_TTL.total_seconds()),
                    "reason": "email is only captured on this server (not delivered), so the link is also shown here (testing)"}
        return {"sent": True}
    if p.settings.strata_show_links:
        link = f"{A._link_base(request, mailed=False)}/dashboard/invite?token={token}"
        return {"sent": False, "link": link, "expires_in_s": int(INVITE_TTL.total_seconds()),
                "reason": "email delivery isn't configured on this server, so the link is shown here (demo mode)"}
    log.warning("invitation not sent: email delivery isn't configured on this server (CP_SMTP_HOST)")
    return {"sent": False}


@router.get("/orgs/{tenant_id}/invitations")
def list_invitations(tenant_id: str, db: DB, authorization: A.Auth = None):
    """Invitations not yet accepted or revoked (expired ones too, to resend)."""
    _manager(db, authorization, tenant_id)
    invs = list(db.scalars(select(StrataInvitation).where(
        StrataInvitation.tenant_id == tenant_id, StrataInvitation.accepted_at.is_(None),
        StrataInvitation.revoked_at.is_(None)).order_by(StrataInvitation.created_at.desc())))
    who = _inviters(db, invs)
    return {"items": [_invitation_view(i, who) for i in invs]}


class InviteIn(BaseModel):
    emails: str | list[str] = Field(description="Addresses, as a list or separated by commas or new lines")
    role: Role = "developer"


@router.post("/orgs/{tenant_id}/invitations", status_code=201)
def invite(tenant_id: str, body: InviteIn, request: Request, db: DB, authorization: A.Auth = None):
    """Invite people by email. The reply says, for each address, `invited` or `already_member`
    (an organization's own members are on its Team page anyway); it is the same whether or not
    an address has a Strata account, and no account is looked up (TM-TEAM-6). An address with a
    pending invitation gets a new link (the old one stops working) and the new role, unless it
    was sent in the last minute or five times already (`already_invited`: resend it later). An
    address whose invitation expired gets that invitation again, refreshed as if new (a fresh link,
    7 days, five sends), not a second one."""
    if isinstance(body.emails, str) and len(body.emails) > MAX_PER_REQUEST * 210:
        raise errors.InvalidRequest(f"at most {MAX_PER_REQUEST} addresses at a time")
    if isinstance(body.emails, list) and len(body.emails) > MAX_PER_REQUEST:
        raise errors.InvalidRequest(f"at most {MAX_PER_REQUEST} addresses at a time")
    acc, mine = _manager(db, authorization, tenant_id)
    if not _may_grant(mine.role, body.role):
        _audit(db, request, acc, "team.invite", tenant_id, result="denied", role=body.role)
        db.commit()
        raise errors.Forbidden("only an owner can invite owners", next_step="Choose another role, or ask an owner.")
    _iam(db, request, authorization, mine, "member.invite", *(["member.add_owner"] if body.role == "owner" else []))
    good, bad = parse_emails(body.emails)
    if bad:
        raise errors.InvalidRequest("some addresses aren't valid: " + ", ".join(bad[:5]),
                                    next_step="Separate addresses with commas or new lines.", invalid=bad[:50])
    if not good:
        raise errors.InvalidRequest("enter at least one email address")
    if len(good) > MAX_PER_REQUEST:
        raise errors.InvalidRequest(f"at most {MAX_PER_REQUEST} addresses at a time",
                                    next_step="Send the rest in another invitation.")
    members = {e for (e,) in db.execute(select(StrataAccount.email).join(
        StrataMembership, StrataMembership.account_id == StrataAccount.id).where(StrataMembership.tenant_id == tenant_id))}
    now = clock.now()
    # Each address keeps one invitation: its latest one not accepted or revoked, expired or not
    # (an expired one is refreshed, not joined by a second); older ones left from before end here.
    latest: dict[str, StrataInvitation] = {}
    for i in _open(db, tenant_id, good):
        if i.email in latest:
            i.revoked_at = now
        else:
            latest[i.email] = i
    pending = {e: i for e, i in latest.items() if i.expires_at > now}
    # A pending invitation is sent again only within the resend rules; otherwise it stays as it is.
    again = {e for e, i in pending.items() if i.last_sent_at <= now - RESEND_AFTER and i.sends < MAX_SENDS}
    fresh = [e for e in good if e not in members and e not in pending]
    to_send = fresh + [e for e in good if e in again]
    open_now = db.scalar(_pending(select(func.count()).select_from(StrataInvitation).where(
        StrataInvitation.tenant_id == tenant_id))) or 0
    if open_now + len(fresh) > MAX_PENDING:
        raise errors.Conflict(f"an organization can have at most {MAX_PENDING} pending invitations",
                              next_step="Revoke ones that aren't needed, or wait for people to accept.")
    if _sent_today(db, tenant_id) + len(to_send) > INVITES_PER_DAY:
        raise _daily_limit()
    t = db.get(Tenant, tenant_id)
    results = []
    for e in good:
        if e in members:
            results.append({"email": e, "status": "already_member"})
            continue
        inv = pending.get(e)
        if inv is not None and e not in again:
            results.append({"email": e, "status": "already_invited", "id": inv.id})
            continue
        if inv is None and e in latest:  # expired: the same invitation again, as if new
            inv = latest[e]
            inv.role, inv.invited_by, inv.expires_at, inv.last_sent_at, inv.sends = \
                body.role, acc.id, now + INVITE_TTL, now, 1
        elif inv is None:
            inv = StrataInvitation(tenant_id=tenant_id, email=e, role=body.role, invited_by=acc.id,
                                   expires_at=now + INVITE_TTL, last_sent_at=now, sends=1)
            db.add(inv)
        else:
            inv.role, inv.invited_by, inv.expires_at, inv.last_sent_at = body.role, acc.id, now + INVITE_TTL, now
            inv.sends += 1
        token = _new_token(inv)
        db.flush()
        d = _deliver(request, e, token, org=t.name, inviter=acc.email, role=body.role)
        _audit(db, request, acc, "team.invite", tenant_id, invitation=inv.id, email=e, role=body.role,
               sent=d.get("sent", False))
        r = {"email": e, "status": "invited", "id": inv.id}
        if "link" in d:
            r["delivery"] = d
        results.append(r)
    db.commit()
    return {"results": results, "role": body.role}


def _open(db, tenant_id: str, emails: list[str]) -> list[StrataInvitation]:
    """The organization's invitations to these addresses not accepted or revoked (expired ones
    too), newest first."""
    return list(db.scalars(select(StrataInvitation).where(
        StrataInvitation.tenant_id == tenant_id, StrataInvitation.email.in_(emails),
        StrataInvitation.accepted_at.is_(None), StrataInvitation.revoked_at.is_(None))
        .order_by(StrataInvitation.created_at.desc(), StrataInvitation.id.desc())))


def _org_invitation(db, tenant_id: str, invitation_id: str) -> StrataInvitation:
    inv = db.get(StrataInvitation, invitation_id)
    if inv is None or inv.tenant_id != tenant_id or inv.accepted_at or inv.revoked_at:
        raise errors.NotFound("invitation not found")
    return inv


@router.post("/orgs/{tenant_id}/invitations/{invitation_id}/resend")
def resend(tenant_id: str, invitation_id: str, request: Request, db: DB, authorization: A.Auth = None):
    """Send a pending (or expired) invitation again, with a new link and 7 more days: the old link
    stops working. At most once a minute, five times in all, within the daily limit."""
    acc, mine = _manager(db, authorization, tenant_id)
    inv = _org_invitation(db, tenant_id, invitation_id)
    if not _may_grant(mine.role, inv.role):
        raise errors.Forbidden("only an owner can resend an invitation to be an owner")
    _iam(db, request, authorization, mine, "member.invite", *(["member.add_owner"] if inv.role == "owner" else []))
    now = clock.now()
    if inv.last_sent_at > now - RESEND_AFTER:
        raise errors.Throttled("this invitation was just sent", next_step="Wait a minute before sending it again.",
                               retry_after=RESEND_AFTER.total_seconds())
    if inv.sends >= MAX_SENDS:
        raise errors.Conflict(f"this invitation was already sent {MAX_SENDS} times",
                              next_step="Revoke it and invite the address again later.")
    if _sent_today(db, tenant_id) + 1 > INVITES_PER_DAY:
        raise _daily_limit()
    token = _new_token(inv)
    inv.sends, inv.last_sent_at, inv.expires_at, inv.invited_by = inv.sends + 1, now, now + INVITE_TTL, acc.id
    for other in _open(db, tenant_id, [inv.email]):  # one invitation per address
        if other.id != inv.id:
            other.revoked_at = now
    t = db.get(Tenant, tenant_id)
    d = _deliver(request, inv.email, token, org=t.name, inviter=acc.email, role=inv.role)
    _audit(db, request, acc, "team.invite_resend", tenant_id, invitation=inv.id, email=inv.email)
    db.commit()
    out = _invitation_view(inv, {acc.id: acc.email})
    if "link" in d:
        out["delivery"] = d
    return out


@router.delete("/orgs/{tenant_id}/invitations/{invitation_id}")
def revoke(tenant_id: str, invitation_id: str, request: Request, db: DB, authorization: A.Auth = None):
    acc, mine = _manager(db, authorization, tenant_id)
    inv = _org_invitation(db, tenant_id, invitation_id)
    if not _may_grant(mine.role, inv.role):
        raise errors.Forbidden("only an owner can revoke an invitation to be an owner")
    _iam(db, request, authorization, mine, "member.invite")
    inv.revoked_at = clock.now()
    _audit(db, request, acc, "team.invite_revoke", tenant_id, invitation=inv.id, email=inv.email)
    db.commit()
    return {"revoked": True, "id": inv.id}


# ---- invitations: the invitee's side -------------------------------------------------------------------

class TokenIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)


def _bad_invite() -> errors.InvalidRequest:
    return errors.InvalidRequest("this invitation is invalid, was already used, or has expired",
                                 next_step="Ask the person who invited you for a new invitation.")


def _live(db, token: str) -> tuple[StrataInvitation, Tenant]:
    """A usable invitation: unused, not revoked, unexpired, to an organization that still exists,
    from someone who may still grant its role (an inviter removed or demoted since can't)."""
    inv = db.scalars(select(StrataInvitation).where(StrataInvitation.token_hash == sha256(token))).first()
    if inv is None or inv.accepted_at or inv.revoked_at or inv.expires_at <= clock.now():
        raise _bad_invite()
    t = db.get(Tenant, inv.tenant_id)
    if t is None or t.state in ("offboarding", "deleted"):
        raise _bad_invite()
    by = db.scalars(select(StrataMembership).where(StrataMembership.tenant_id == inv.tenant_id,
                                                   StrataMembership.account_id == inv.invited_by)).first()
    inviter = db.get(Principal, by.principal_id) if by is not None else None
    # An inviter removed since (here, or through DELETE /v1/tenants/{id}/members/{principal}) can't.
    if by is None or inviter is None or inviter.status != "active" or not _may_grant(by.role, inv.role):
        raise _bad_invite()
    return inv, t


def _signed_in(db, authorization: str | None) -> StrataAccount | None:
    try:
        return A.current_account(db, authorization) if authorization else None
    except errors.ControlPlaneError:
        return None


@router.post("/invitations/lookup")
def lookup(body: TokenIn, db: DB, authorization: A.Auth = None):
    """What an invitation link is for (the invite page): the organization, the role, the invited
    address and who sent it, and who is signed in now. Only the link's holder learns these, and
    nothing here says whether the address has an account."""
    inv, t = _live(db, body.token)
    by = db.get(StrataAccount, inv.invited_by)
    acc = _signed_in(db, authorization)
    return {"organization": {"id": t.id, "name": t.name}, "email": inv.email, "role": inv.role,
            "role_label": ROLE_LABELS.get(inv.role, inv.role), "invited_by": by.email if by else None,
            "expires_at": inv.expires_at.isoformat(), "signed_in_as": acc.email if acc else None,
            "email_matches": bool(acc and acc.email.lower() == inv.email)}


def _claim(db, inv: StrataInvitation, token: str, account_id: str) -> bool:
    """Mark the invitation used in one conditional UPDATE: a link works once, even sent twice at once."""
    now = clock.now()
    res = db.execute(update(StrataInvitation)
                     .where(StrataInvitation.id == inv.id, StrataInvitation.token_hash == sha256(token),
                            StrataInvitation.accepted_at.is_(None), StrataInvitation.revoked_at.is_(None),
                            StrataInvitation.expires_at > now)
                     .values(accepted_at=now, accepted_by=account_id).execution_options(synchronize_session=False))
    return res.rowcount == 1


def _accepted(db, request: Request, acc: StrataAccount, inv: StrataInvitation, t: Tenant, token: str) -> StrataMembership:
    if not _claim(db, inv, token, acc.id):
        db.rollback()
        raise _bad_invite()
    m = db.scalars(select(StrataMembership).where(StrataMembership.tenant_id == t.id,
                                                  StrataMembership.account_id == acc.id)).first()
    if m is None:  # already a member: the invitation is used up, the role stays as it is
        m = _join(db, acc, t.id, inv.role, None)
    A._audit(db, request, acc.id, "team.invite_accept", tenant_id=t.id, invitation=inv.id, role=m.role,
             invited_by=inv.invited_by)
    return m


@router.post("/invitations/accept")
def accept(body: TokenIn, request: Request, db: DB, authorization: A.Auth = None):
    """Join with the signed-in account. Its email must be the invited address (case aside): an
    invitation is for an address, and can't be used by whoever holds the link (TM-TEAM-2). With
    "Require MFA" on, the new member gets no org token until they turn it on (POST /orgs/{id}/token)."""
    acc = A.current_account(db, authorization)
    inv, t = _live(db, body.token)
    if acc.email.lower() != inv.email:
        A._audit(db, request, acc.id, "team.invite_accept", tenant_id=t.id, result="denied", invitation=inv.id,
                 reason="email_mismatch")
        db.commit()
        raise errors.Forbidden("this invitation is for a different email address",
                               next_step=f"Sign out, then sign in or sign up as {inv.email}.",
                               invited_email=inv.email, signed_in_as=acc.email)
    m = _accepted(db, request, acc, inv, t, body.token)
    db.commit()
    return {"organization": A._org_view(m, t, db=db), "account": A._account_view(db, acc)}


class InviteSignUpIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    password: str = Field(min_length=8, max_length=200)


@router.post("/invitations/signup")
def signup(body: InviteSignUpIn, request: Request, db: DB):
    """Create an account for the invited address and join: the link, mailed to that address,
    proves the mailbox as a confirmation link does, so the account is confirmed at once; the
    password is chosen here, as at sign-up. An address with an unconfirmed sign-up (perhaps
    someone else's) is claimed: its password is replaced and its links voided, as GitHub sign-in
    does (TM-GITHUB-8). An address that already has an account signs in instead."""
    inv, t = _live(db, body.token)
    acc = db.scalars(select(StrataAccount).where(StrataAccount.email == inv.email)).first()
    if acc is not None and acc.verified_at is not None:
        raise errors.Conflict("this address already has a Strata account",
                              next_step="Sign in to accept the invitation.", signin_required=True)
    now = clock.now()
    if acc is None:
        acc = StrataAccount(email=inv.email, password_hash=hash_password(body.password), verified_at=now)
        db.add(acc)
        db.flush()
    else:
        acc.password_hash, acc.verified_at, acc.failed_signins, acc.locked_until = \
            hash_password(body.password), now, 0, None
        A.void_links(db, acc.id)
    m = _accepted(db, request, acc, inv, t, body.token)
    A._audit(db, request, acc.id, "account.signup", via="invitation")
    session = A._new_session(db, acc)
    db.commit()
    return {"session": session, "organization": A._org_view(m, t, db=db), "account": A._account_view(db, acc)}
