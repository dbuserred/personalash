"""The public PgBouncer in front of the engine, and the controller's part in it.

The deployment (deploy/aws/deploy.sh, "pg_endpoint") runs two CloudNativePG Poolers on the engine:
`engine-pooler-tx` (pool_mode transaction) and `engine-pooler-session` (session), each behind its own
AWS Network Load Balancer, TCP passthrough with client IP preservation, so PgBouncer itself sees
the client's address and terminates TLS (pg_hba refuses every hostnossl connection). Their authentication is
Strata's, not CloudNativePG's built-in one:

  * auth_query: `SELECT usename, passwd FROM _cp_pooler.lookup($1)` as `cp_pooler_auth`
    (endpoint.LOOKUP_SQL): only members of cp_pooler_login that are neither superusers nor
    replication roles can be looked up, so no other role on the engine can be tried;
  * auth_type hba, with the rules rendered here from every enabled project's allow-list:

        hostnossl all all 0.0.0.0/0 reject              no TLS, no entry (no downgrade)
        hostnossl all all ::/0 reject
        hostssl <database> <role> <cidr> scram-sha-256  per project role and allowed range
        host all all 0.0.0.0/0 reject                   everything else
        host all all ::/0 reject

    A role is let in only to its own project's database and only from that project's ranges; the
    final rejects come before the catch-all rule CloudNativePG appends.

With the read pooler on (deploy.sh CP_PG_READ_POOLER), a third Pooler, `engine-pooler-read` (type ro:
server connections to the region's replicas only), gets exactly the same rules, auth_query and TLS:
deploy.sh adds it to settings.pg_endpoint_poolers and to the controller's Role, and the controller
writes the same lines to every Pooler named there.

The controller (sync_pass) writes the rules into the Poolers' `spec.pgbouncer.pg_hba` with a merge
patch through the Kubernetes API (its service account may get and patch those Poolers only);
CloudNativePG reloads PgBouncer without dropping connections. In "direct" mode they are written to
<data_dir>/pg-endpoint/pg_hba.conf instead, for inspection (nothing enforces them locally).

The same pass samples pg_stat_activity for the projects' logins: a direct connection counts as the
project's activity (a busy endpoint isn't scaled to zero under its clients), and wakes a sleeping
project the way a request to its API would.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import time
from pathlib import Path

from sqlalchemy import select

from ... import clock
from . import endpoint as E

log = logging.getLogger("control_plane.strata.pg_endpoint")

HEAD = ["hostnossl all all 0.0.0.0/0 reject", "hostnossl all all ::/0 reject"]
TAIL = ["host all all 0.0.0.0/0 reject", "host all all ::/0 reject"]
ACTIVITY_EVERY_S = 30.0
CONVERGE_EVERY_S = 300.0
REAPPLY_EVERY_S = 300.0
now_s = time.monotonic
K8S_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"


def rules(entries: list[tuple[str, list[str], list[str]]]) -> list[str]:
    """[(database, [roles], [cidrs])] -> the pooler's pg_hba lines (deterministic order)."""
    lines = list(HEAD)
    for database, roles, cidrs in sorted(entries):
        if not E.NAME.fullmatch(database):  # the whole name: a trailing newline would split the line
            continue
        nets = []
        for cidr in cidrs:  # normalized again: only an address range ever reaches a line
            try:
                nets.append(str(ipaddress.ip_network(str(cidr), strict=False)))
            except ValueError:
                nets.append(None)
        for role in sorted(set(roles)):
            if not E.NAME.fullmatch(role):
                continue
            for net in nets:
                if net:
                    lines.append(f"hostssl {database} {role} {net} scram-sha-256")
    return lines + TAIL


def project_roles(row, fivetran_row=None) -> list[str]:
    """The logins of a project the allow-list applies to. Off means off: Fivetran's logins too."""
    if not row.enabled:
        return []
    out = [row.login_role]
    if fivetran_row is not None:
        for part in ("destination", "source"):
            r = (getattr(fivetran_row, part) or {}).get("role")
            if r:
                out.append(r)
    return out


def current_rules(db) -> list[str]:
    from ...models import StrataFivetran, StrataPgEndpoint

    entries = []
    for row in db.scalars(select(StrataPgEndpoint)):
        cidrs = E.effective_cidrs(row)
        roles = project_roles(row, db.get(StrataFivetran, row.project_id))
        if roles and cidrs:
            entries.append((row.database, roles, cidrs))
    return rules(entries)


# ---- where the rules go ----------------------------------------------------------------------------------

class FileSink:
    def __init__(self, settings):
        self.path = Path(settings.data_dir) / "pg-endpoint" / "pg_hba.conf"

    def apply(self, lines: list[str]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text("\n".join(lines) + "\n")
        os.replace(tmp, self.path)


class KubernetesSink:
    """Merge-patches spec.pgbouncer.pg_hba of the named Poolers, with the pod's service-account
    token, to the cluster's own API server (a fixed address from the pod's environment)."""

    def __init__(self, settings, base: str | None = None, token_dir: str = K8S_DIR):
        host, port = os.environ.get("KUBERNETES_SERVICE_HOST", ""), os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        self.base = base or (f"https://{host}:{port}" if host else "")
        self.token_dir = Path(token_dir)
        self.namespace, self.poolers = settings.pg_endpoint_namespace, settings.pg_endpoint_poolers

    def apply(self, lines: list[str]) -> None:
        import httpx

        if not self.base:
            raise RuntimeError("not running in Kubernetes (KUBERNETES_SERVICE_HOST is unset)")
        token = (self.token_dir / "token").read_text().strip()
        ca = self.token_dir / "ca.crt"
        body = json.dumps({"spec": {"pgbouncer": {"pg_hba": lines}}}).encode()
        with httpx.Client(timeout=10, verify=str(ca) if ca.exists() else True, follow_redirects=False) as c:
            for name in self.poolers:
                r = c.patch(f"{self.base}/apis/postgresql.cnpg.io/v1/namespaces/{self.namespace}/poolers/{name}",
                            content=body, headers={"Authorization": f"Bearer {token}",
                                                   "Content-Type": "application/merge-patch+json"})
                if r.status_code >= 300:
                    raise RuntimeError(f"patching Pooler {name} answered {r.status_code}")


def sink_for(settings):
    m = E.mode(settings)
    if m == "pooler":
        return KubernetesSink(settings)
    if m == "direct":
        return FileSink(settings)
    return None


# ---- the controller's pass ----------------------------------------------------------------------------------

class State:
    """What this controller process last wrote, and when it last sampled and converged."""

    def __init__(self):
        self.applied: str | None = None
        self.applied_at = 0.0
        self.sampled = 0.0
        self.converged = 0.0
        self.platform_roles = False
        self.sink = None


def sync_pass(platform, state: State, mine=None) -> int:
    """Write the rules if they changed; sample activity; re-apply grants now and then. Never raises."""
    settings = platform.settings
    if not E.mode(settings):
        return 0
    try:
        backend = E.engine(platform)
    except Exception:  # noqa: BLE001 - a simulated engine: nothing to do
        return 0
    if not state.platform_roles:
        try:
            E.ensure_platform_roles(backend, os.environ.get("CP_PG_POOLER_AUTH_PASSWORD") or None)
            state.platform_roles = True
        except Exception:  # noqa: BLE001
            log.warning("could not create the pooler's platform roles; retrying next pass", exc_info=True)
    n = 0
    try:
        with platform.sessions() as db:
            lines = current_rules(db)
        digest = hashlib.sha256("\n".join(lines).encode()).hexdigest()
        # Unchanged rules are written again now and then: a Pooler made again by a deploy (or
        # edited by hand) gets the projects' allow-lists back.
        if digest != state.applied or now_s() - state.applied_at >= REAPPLY_EVERY_S:
            state.sink = state.sink or sink_for(settings)
            state.sink.apply(lines)
            state.applied, state.applied_at = digest, now_s()
            log.info("pooler allow-list updated (%d rules)", len(lines) - len(HEAD) - len(TAIL))
            n += 1
    except Exception:  # noqa: BLE001 - retried next pass; the previous rules stay in force
        log.warning("could not write the pooler's allow-list; retrying next pass", exc_info=True)
    now = time.monotonic()
    if now - state.sampled >= ACTIVITY_EVERY_S:
        state.sampled = now
        try:
            n += sample_activity(platform, backend, mine)
        except Exception:  # noqa: BLE001
            log.warning("sampling the endpoint's connections failed", exc_info=True)
    if now - state.converged >= CONVERGE_EVERY_S:
        state.converged = now
        try:
            converge_all(platform)
        except Exception:  # noqa: BLE001
            log.warning("re-applying endpoint grants failed", exc_info=True)
    return n


def sample_activity(platform, backend, mine=None) -> int:
    """Projects with sessions on their logins: activity on the main endpoint; a sleeping one wakes."""
    from ...models import Project, Resource, StrataFivetran, StrataPgEndpoint

    with platform.sessions() as db:
        rows = [r for r in db.scalars(select(StrataPgEndpoint).where(StrataPgEndpoint.enabled.is_(True)))
                if mine is None or mine(db, r.tenant_id)]
        by_role = {}
        for r in rows:
            for role in project_roles(r, db.get(StrataFivetran, r.project_id)):
                by_role[role] = r.project_id
        if not by_role:
            return 0
        busy = {u for u, c in backend._run("SELECT usename, count(*) FROM pg_catalog.pg_stat_activity "
                                           "WHERE usename = ANY(%s) GROUP BY 1", (list(by_role),), fetch=True) if c}
        if getattr(platform.settings, "pg_endpoint_read_host", ""):
            busy |= E.replica_sessions(backend, list(by_role))  # the read pooler's sessions are on the replicas
        woke = 0
        for pid in {by_role[u] for u in busy}:
            from ...mainbranch import main_endpoint

            ep = main_endpoint(db, pid)
            proj = db.get(Project, pid)
            if ep is None or proj is None or proj.deleted_at is not None:
                continue
            from ..inactivity import paused_row, touch_in

            if paused_row(db, pid) is not None:
                continue  # paused for inactivity: never woken by a connection (the engine refuses its logins)
            touch_in(db, platform, pid, "postgres")  # a direct connection is the project's activity
            if ep.state == "suspended":
                woke += _wake(platform, db, ep)
            else:
                ep.last_activity_at = clock.now()
        db.commit()
        return woke


def _wake(platform, db, ep) -> int:
    from ...authz import SYSTEM
    from ...models import Project, Tenant
    from ...operations import find_replay, submit
    from ...states import transition
    from ...workflows import start_cu

    key = f"pg-endpoint-wake:{ep.id}:{ep.state_changed_at.isoformat()}"
    req = {"resource_id": ep.id, "trigger": "pg-endpoint"}
    if find_replay(db, tenant_scope=ep.tenant_id, scope_id=ep.project_id, key=key, type="resource.resume", request=req):
        return 0
    proj = db.get(Project, ep.project_id)
    try:
        platform.admission.check(db, tenant=db.get(Tenant, ep.tenant_id), project=proj, region=ep.region,
                                 need_cu_s=start_cu(ep.spec) * platform.settings.admission_window_s, what="resume",
                                 environment_id=ep.environment_id)
    except Exception:  # noqa: BLE001 - over its allowance: it stays asleep (its clients see the engine refuse)
        return 0
    transition(ep, "resuming")
    submit(db, SYSTEM, type="resource.resume", tenant_id=ep.tenant_id, scope_id=ep.project_id, request=req,
           ttl_hours=platform.settings.idempotency_ttl_hours, workspace_id=ep.workspace_id,
           project_id=ep.project_id, resource_id=ep.id, idempotency_key=key)
    return 1


def converge_all(platform) -> None:
    from ...models import Project, StrataPgEndpoint

    with platform.sessions() as db:
        for row in list(db.scalars(select(StrataPgEndpoint).where(StrataPgEndpoint.enabled.is_(True)))):
            proj = db.get(Project, row.project_id)
            if proj is None or proj.deleted_at is not None:
                continue
            try:
                E.converge(platform, row, db, proj)
                db.commit()
            except Exception:  # noqa: BLE001 - one project never stops the others
                db.rollback()
                log.warning("could not re-apply the endpoint of %s", row.project_id, exc_info=True)
        # Turned off, but the login's removal didn't finish (E.disable): it can't sign in, and is
        # dropped here (another tenant's lock or a lagging replica held it up).
        for row in list(db.scalars(select(StrataPgEndpoint).where(
                StrataPgEndpoint.enabled.is_(False), StrataPgEndpoint.status.in_(("disabling", "disable_failed"))))):
            try:
                E.retry_disabled(platform, row, db)
                db.commit()
            except Exception:  # noqa: BLE001
                db.rollback()
                log.warning("could not finish removing the endpoint login of %s", row.project_id, exc_info=True)
