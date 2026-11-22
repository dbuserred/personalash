"""Point-in-time restore (DAT-02). Runs on the simulation always, and on real Postgres when
CP_TEST_MERCURY_URL is set (as in CI)."""
import time
import uuid

import pytest

from control_plane import clock


class Db:
    """Write and read a project's branch through its endpoint, on either backend."""

    def __init__(self, client, corp, platform, pid):
        self.client, self.corp, self.pid = client, corp, pid
        self.m = platform.registry.get("mercury")

    def creds(self, ep_id):
        return self.client.post(f"/v1/projects/{self.pid}/resources/{ep_id}/credentials:reveal",
                                headers=self.corp.h).json()

    def setup(self, ep_id):
        if self.m.real:
            import psycopg

            with psycopg.connect(self.creds(ep_id)["connection_uri"]) as c:
                c.execute("CREATE TABLE notes (id serial PRIMARY KEY, body text)")

    def put(self, ep_id, key, value):
        c = self.creds(ep_id)
        if self.m.real:
            import psycopg

            with psycopg.connect(c["connection_uri"]) as conn:
                conn.execute("INSERT INTO notes (body) VALUES (%s)", (f"{key}={value}",))
        else:
            self.m.backend.write(c["user"], c["password"], c["database"], key, value)

    def change(self, ep_id, key, value):
        c = self.creds(ep_id)
        if self.m.real:
            import psycopg

            with psycopg.connect(c["connection_uri"]) as conn:
                conn.execute("UPDATE notes SET body = %s WHERE body LIKE %s", (f"{key}={value}", f"{key}=%"))
        else:
            self.m.backend.write(c["user"], c["password"], c["database"], key, value)

    def drop(self, ep_id, key):
        c = self.creds(ep_id)
        if self.m.real:
            import psycopg

            with psycopg.connect(c["connection_uri"]) as conn:
                conn.execute("DELETE FROM notes WHERE body LIKE %s", (f"{key}=%",))
        else:
            self.m.backend.delete(c["user"], c["password"], c["database"], key)

    def rows(self, ep_id) -> dict:
        c = self.creds(ep_id)
        if self.m.real:
            import psycopg

            with psycopg.connect(c["connection_uri"]) as conn:
                return dict(r[0].split("=", 1) for r in conn.execute("SELECT body FROM notes ORDER BY id"))
        return dict(self.m.backend.databases[c["database"]]["rows"])


def _endpoint(client, corp, pid, branch_id, name, run):
    r = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "mercury", "kind": "endpoint", "name": name, "parent_id": branch_id, "spec": {"max_cu": 1}})
    assert r.status_code == 202, r.text
    run()
    return r.json()["resource"]["id"]


def _restore(client, corp, pid, branch_id, at, name, run):
    r = client.post(f"/v1/projects/{pid}/resources/{branch_id}:restore-to-point", headers=corp.headers(
        key=uuid.uuid4().hex), json={"at": at.isoformat(), "name": name})
    assert r.status_code == 202, r.text
    run()
    op = corp.op(r.json()["operation"]["id"])
    assert op["state"] == "succeeded", op
    return r.json()["resource"]["id"]


def _tick():
    time.sleep(0.4)  # real time: Postgres stamps the journal with its own clock
    t = clock.now()
    time.sleep(0.4)
    return t


def test_marker_row_absent_before_and_present_after(client, paid_tenant, run, platform):
    """DAT-02 acceptance: write a marker row, then restore to a time just before and just after it;
    the marker is absent and present as expected."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch", "main")
    ep = corp.one(pid, "endpoint")["id"]
    assert br["observed"]["pitr_since"]
    win = client.get(f"/v1/projects/{pid}/resources/{br['id']}/recovery-window", headers=corp.h).json()
    assert win["window_s"] == 7 * 86400 and win["recovery_point_s"] == 0 and win["earliest"]

    db = Db(client, corp, platform, pid)
    db.setup(ep)
    db.put(ep, "first", "1")
    before = _tick()
    db.put(ep, "marker", "here")
    after = _tick()
    db.change(ep, "first", "changed")
    db.drop(ep, "marker")
    later = _tick()

    b1 = _restore(client, corp, pid, br["id"], before, "before-marker", run)
    b2 = _restore(client, corp, pid, br["id"], after, "after-marker", run)
    b3 = _restore(client, corp, pid, br["id"], later, "after-changes", run)
    assert db.rows(_endpoint(client, corp, pid, b1, "ep-before", run)) == {"first": "1"}
    assert db.rows(_endpoint(client, corp, pid, b2, "ep-after", run)) == {"first": "1", "marker": "here"}
    e3 = _endpoint(client, corp, pid, b3, "ep-later", run)
    assert db.rows(e3) == {"first": "changed"}
    # The source is untouched, and a restored branch is writable and continues its sequences.
    assert db.rows(ep) == {"first": "changed"}
    db.put(e3, "new", "row")
    assert db.rows(e3) == {"first": "changed", "new": "row"}
    restored = corp.one(pid, "branch", "after-marker")
    assert restored["observed"]["restored_to"] == after.isoformat()


def test_restore_uses_a_later_backup_as_its_base(client, paid_tenant, run, platform):
    """Only the journal after the base backup is replayed; changes the base already holds are not
    applied twice."""
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch", "main")
    ep = corp.one(pid, "endpoint")["id"]
    db = Db(client, corp, platform, pid)
    db.setup(ep)
    db.put(ep, "a", "1")
    r = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=corp.h)
    assert r.status_code == 202
    run()
    db.put(ep, "b", "2")
    at = _tick()
    target = _restore(client, corp, pid, br["id"], at, "from-later-base", run)
    with platform.sessions() as s:
        from control_plane.models import Operation

        op = s.query(Operation).filter(Operation.type == "backup.restore_to_point",
                                       Operation.resource_id == target).one()
        assert op.result["base_backup_id"] == r.json()["backup"]["id"]
    assert db.rows(_endpoint(client, corp, pid, target, "ep", run)) == {"a": "1", "b": "2"}


def test_free_plan_has_no_point_in_time_restore_and_the_window_is_enforced(client, dev, paid_tenant, run):
    pid, _ = dev.create_project(run=run)
    br = dev.one(pid, "branch", "main")
    assert not br["observed"].get("pitr_since")
    r = client.post(f"/v1/projects/{pid}/resources/{br['id']}:restore-to-point", headers=dev.h,
                    json={"at": clock.now().isoformat()})
    assert r.status_code == 403 and r.json()["error"]["next_step"]
    plans = client.get("/v1/meta").json()["plans"]
    assert plans["free"]["point_in_time_restore"] == {"window_s": 0, "recovery_point_s": None}
    assert plans["payg"]["point_in_time_restore"]["window_s"] == 7 * 86400
    assert plans["committed"]["point_in_time_restore"]["window_s"] == 30 * 86400

    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch", "main")
    from datetime import timedelta

    for at in (clock.now() - timedelta(days=1), clock.now() + timedelta(hours=1)):
        r = client.post(f"/v1/projects/{pid}/resources/{br['id']}:restore-to-point", headers=corp.h,
                        json={"at": at.isoformat()})
        assert r.status_code == 422 and r.json()["error"]["details"]["earliest"]


def test_upgrading_turns_journaling_on_with_a_fresh_base(client, dev, run, platform):
    """After free -> paid, existing branches start journaling and get a base backup at once."""
    pid, _ = dev.create_project(run=run)
    br = dev.one(pid, "branch", "main")
    client.post(f"/v1/tenants/{dev.tenant_id}/billing/payment-method", headers=dev.h,
                json={"token": "tok_visa", "address": {"country": "US"}})
    client.post(f"/v1/tenants/{dev.tenant_id}:upgrade", json={"plan": "payg", "accept_charges": True}, headers=dev.h)
    run()
    br = dev.one(pid, "branch", "main")
    assert br["observed"]["pitr_since"]
    backups = client.get(f"/v1/projects/{pid}/backups", headers=dev.h).json()["items"]
    assert any(b["state"] == "ready" for b in backups)
    win = client.get(f"/v1/projects/{pid}/resources/{br['id']}/recovery-window", headers=dev.h).json()
    assert win["earliest"] and win["window_s"] == 7 * 86400


def test_tenant_roles_cannot_read_or_change_the_journal(client, paid_tenant, run, platform):
    psycopg = pytest.importorskip("psycopg")
    if not platform.registry.get("mercury").real:
        pytest.skip("needs the Postgres backend (set CP_TEST_MERCURY_URL)")
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    ep = corp.one(pid, "endpoint")["id"]
    uri = client.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=corp.h).json()["connection_uri"]
    for stmt in ("SELECT * FROM _cp_pitr.journal", "UPDATE _cp_pitr.settings SET enabled = false",
                 "DELETE FROM _cp_pitr.journal"):
        with psycopg.connect(uri) as c:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute(stmt)
