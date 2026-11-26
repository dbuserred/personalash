"""The assistant's persistent memory: server-side conversations with append-only history and
server-side compaction.

A fake Anthropic client stands in for the API (the module's client is patched through
platform.assistant_client): it returns scripted responses and records every request, so the
tests check the request shapes (betas, context management, tool order, the stable prefix) as
well as what is stored."""
import copy
import json

import pytest
from sqlalchemy import select

from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401  (fixtures)
from tests.test_strata_ai import Block, Resp


class Fake:
    """A scripted Claude. `script` items are Resp objects or callables taking the request."""

    def __init__(self, *script):
        self.script, self.requests = list(script), []
        self.beta = self
        self.messages = self

    def create(self, **kw):
        self.requests.append(copy.deepcopy(kw))
        nxt = self.script.pop(0) if self.script else Resp([{"type": "text", "text": "ok"}], "end_turn")
        return nxt(kw) if callable(nxt) else nxt

    def then(self, *more):
        self.script += list(more)
        return self


def text(t):
    return Resp([{"type": "text", "text": t}], "end_turn")


def ask(sc, p, prompt, cid=None, headers=None, status=200):
    body = {"prompt": prompt, **({"conversation_id": cid} if cid else {})}
    r = sc.post(f"/strata/v1/projects/{p['pid']}/assistant", json=body, headers=headers or p["h"])
    assert r.status_code == status, r.text
    return r.json()


def editor_identity(sc, p, name="teammate"):
    """Another principal with editor rights on the project: a different person to the assistant."""
    r = sc.post(f"/v1/projects/{p['pid']}/service-identities", headers=p["h"], json={"name": name, "role": "editor"})
    assert r.status_code in (200, 201), r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def another_device(sc, email="dev@example.com", password="correct horse"):
    """Sign in again (a new session, a new organization token): another device, or days later."""
    r = sc.post("/strata/v1/signin", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    s = {"Authorization": f"Bearer {r.json()['session']}"}
    oid = sc.get("/strata/v1/me", headers=s).json()["organizations"][0]["id"]
    return {"Authorization": f"Bearer {sc.post(f'/strata/v1/orgs/{oid}/token', headers=s).json()['token']}"}


def prefix(req) -> str:
    """The stable prefix's bytes: tools, then system."""
    return json.dumps({"tools": req["tools"], "system": req["system"]}, sort_keys=True)


# ---- 1. server-side conversations ------------------------------------------------------------------

@needs_pg
def test_a_conversation_is_kept_on_the_server_and_resumes_from_anywhere(sc, project, sapp):
    p = project
    fake = Fake(text("You have no tables yet."), text("Still none."))
    sapp.state.platform.assistant_client = fake
    a = ask(sc, p, "what tables do I have?")
    cid = a["conversation_id"]
    assert cid.startswith("aic_") and a["reply"] == "You have no tables yet." and a["state"] == "idle"
    # Another device: a fresh organization token for the same account sees and resumes it.
    lst = sc.get(f"/strata/v1/projects/{p['pid']}/assistant/conversations", headers=p["h"]).json()["items"]
    assert [c["id"] for c in lst] == [cid] and lst[0]["title"] == "what tables do I have?"
    conv = sc.get(f"/strata/v1/projects/{p['pid']}/assistant/conversations/{cid}", headers=p["h"]).json()
    assert [i["role"] for i in conv["items"]] == ["user", "assistant"]
    assert conv["items"][1]["reply"] == "You have no tables yet."
    assert "messages" not in conv and "content" not in json.dumps(conv["items"])  # stored blocks stay inside
    b = ask(sc, p, "and now?", cid)
    assert b["conversation_id"] == cid
    # The history went back as stored, with the new question appended.
    assert fake.requests[1]["messages"] == fake.requests[0]["messages"] + [
        {"role": "assistant", "content": [{"type": "text", "text": "You have no tables yet."}]},
        {"role": "user", "content": "and now?"}]
    # Deleting it removes it everywhere.
    assert sc.delete(f"/strata/v1/projects/{p['pid']}/assistant/conversations/{cid}", headers=p["h"]).status_code == 204
    assert sc.get(f"/strata/v1/projects/{p['pid']}/assistant/conversations/{cid}", headers=p["h"]).status_code == 404
    assert sc.get(f"/strata/v1/projects/{p['pid']}/assistant/conversations", headers=p["h"]).json()["items"] == []


@needs_pg
def test_the_request_enables_compaction_and_context_editing(sc, project, sapp):
    fake = Fake(text("hi"))
    sapp.state.platform.assistant_client = fake
    ask(sc, project, "hello")
    req = fake.requests[0]
    assert {"server-side-fallback-2026-07-01", "thinking-binding-controls-2026-08-01", "compact-2026-01-12",
            "context-management-2025-06-27"} <= set(req["betas"])
    edits = req["context_management"]["edits"]
    assert [e["type"] for e in edits] == ["clear_tool_uses_20250919", "compact_20260112"]
    assert req["fallbacks"] == "default" and req["output_config"]["effort"] == "medium"
    assert req["thinking"] == {"type": "adaptive", "block_binding": {"prefix_mismatch_behavior": "drop_block"}}
    # The model is the configured one, whatever it is.
    assert req["model"] == sapp.state.platform.settings.strata_assistant_model
    # The frozen system prompt carries the cache breakpoint; automatic caching covers the tail.
    assert req["system"][-1]["cache_control"] == {"type": "ephemeral"} and req["cache_control"] == {"type": "ephemeral"}


@needs_pg
def test_a_compaction_block_goes_back_exactly_as_it_came(sc, project, sapp):
    compaction = {"type": "compaction", "content": "Summary: the person is building a todo app.",
                  "encrypted_content": "opaque=="}
    fake = Fake(Resp([compaction, {"type": "text", "text": "Noted."}], "end_turn"), text("Sure."))
    sapp.state.platform.assistant_client = fake
    cid = ask(sc, project, "long conversation")["conversation_id"]
    ask(sc, project, "continue", cid)
    sent = fake.requests[1]["messages"][1]
    assert sent == {"role": "assistant", "content": [compaction, {"type": "text", "text": "Noted."}]}


@needs_pg
def test_a_long_conversation_doesnt_end_and_is_sent_from_its_latest_compaction(sc, project, sapp, monkeypatch):
    """The old "this conversation is too long" error is gone: compaction keeps the context small,
    and a history past MAX_SEND_BYTES is sent from its latest compaction block on."""
    from control_plane.strata import assistant as A

    monkeypatch.setattr(A, "MAX_SEND_BYTES", 5_000)
    big = "x" * 3_000
    fake = Fake(text(big), Resp([{"type": "compaction", "content": "S"}, {"type": "text", "text": "ok"}], "end_turn"),
                text(big), text("fine"))
    sapp.state.platform.assistant_client = fake
    cid = ask(sc, project, "one")["conversation_id"]
    for q in ("two", "three", "four"):
        ask(sc, project, q, cid)
    last = fake.requests[-1]["messages"]
    assert last[0] == {"role": "user", "content": "two"}            # the user turn before the compaction
    assert last[1]["content"][0] == {"type": "compaction", "content": "S"}
    assert last[-1] == {"role": "user", "content": "four"}


@needs_pg
def test_history_is_append_only(sc, project, sapp):
    from control_plane.models import StrataAiTurn

    sql(sc, project, "create table notes (id int primary key)")
    fake = Fake(Resp([{"type": "thinking", "thinking": "", "signature": "sig1"},
                      {"type": "tool_use", "id": "toolu_1", "name": "list_tables", "input": {}}], "tool_use"),
                text("One table."), text("Bye."))
    sapp.state.platform.assistant_client = fake
    cid = ask(sc, project, "tables?")["conversation_id"]
    ask(sc, project, "thanks", cid)
    # Each request's messages are the previous request's, unchanged, plus what came after.
    for a, b in zip(fake.requests, fake.requests[1:]):
        assert b["messages"][:len(a["messages"])] == a["messages"]
        assert prefix(a) == prefix(b)
    assert fake.requests[1]["messages"][1]["content"][0] == {"type": "thinking", "thinking": "", "signature": "sig1"}
    # The store refuses to edit a turn.
    with sapp.state.platform.sessions() as db:
        t = db.scalars(select(StrataAiTurn).where(StrataAiTurn.conversation_id == cid)).first()
        t.content = "rewritten"
        with pytest.raises(RuntimeError, match="append-only"):
            db.commit()


@needs_pg
def test_conversations_are_private_to_their_owner_and_project(sc, project, sapp):
    p = project
    sapp.state.platform.assistant_client = Fake(text("mine"))
    cid = ask(sc, p, "my question")["conversation_id"]
    other = editor_identity(sc, p)
    # A teammate on the same project doesn't see it, can't read it, continue it or delete it.
    assert sc.get(f"/strata/v1/projects/{p['pid']}/assistant/conversations", headers=other).json()["items"] == []
    assert sc.get(f"/strata/v1/projects/{p['pid']}/assistant/conversations/{cid}", headers=other).status_code == 404
    ask(sc, p, "hijack", cid, headers=other, status=404)
    assert sc.delete(f"/strata/v1/projects/{p['pid']}/assistant/conversations/{cid}", headers=other).status_code == 404
    # Another project in the same organization: the id doesn't reach across.
    ws = sc.get(f"/v1/projects/{p['pid']}", headers=p["h"]).json()["workspace_id"]
    r = sc.post("/v1/projects", json={"workspace_id": ws, "name": "second"}, headers=p["h"])
    assert r.status_code == 202, r.text
    run(sapp)
    pid2 = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    assert sc.get(f"/strata/v1/projects/{pid2}/assistant/conversations/{cid}", headers=p["h"]).status_code == 404
    # Another organization's account can't reach the project at all.
    s2 = account(sc, "stranger@example.com")
    _, _, h2 = org(sc, s2, "Other Org")
    assert sc.get(f"/strata/v1/projects/{p['pid']}/assistant/conversations/{cid}", headers=h2).status_code in (403, 404)


@needs_pg
def test_two_questions_at_once_in_one_conversation_are_refused(sc, project, sapp):
    from control_plane.models import StrataAiConversation

    sapp.state.platform.assistant_client = Fake(text("a"))
    cid = ask(sc, project, "first")["conversation_id"]
    with sapp.state.platform.sessions() as db:
        from control_plane import clock
        from datetime import timedelta

        c = db.get(StrataAiConversation, cid)
        c.state, c.lease_until = "running", clock.now() + timedelta(minutes=5)
        db.commit()
    ask(sc, project, "second", cid, status=409)
    # A lease left by a crashed process expires, and the conversation carries on.
    from control_plane import clock

    clock.advance(16 * 60)
    assert ask(sc, project, "third", cid)["reply"] == "ok"


@needs_pg
def test_a_conversation_from_before_this_deploy_is_imported(sc, project, sapp):
    """A dashboard tab opened before conversations moved to the server sends its history."""
    fake = Fake(text("Welcome back."))
    sapp.state.platform.assistant_client = fake
    old = [{"role": "user", "content": "hi"}, {"role": "assistant", "content": [{"type": "text", "text": "Hello!"}]}]
    out = sc.post(f"/strata/v1/projects/{project['pid']}/assistant", json={"prompt": "again", "messages": old},
                  headers=project["h"]).json()
    assert fake.requests[0]["messages"] == old + [{"role": "user", "content": "again"}]
    conv = sc.get(f"/strata/v1/projects/{project['pid']}/assistant/conversations/{out['conversation_id']}",
                  headers=project["h"]).json()
    assert [i.get("text") or i.get("reply") for i in conv["items"]] == ["hi", "Hello!", "again", "Welcome back."]


@needs_pg
def test_deleting_the_project_deletes_its_conversations(sc, project, sapp):
    from control_plane.models import StrataAiConversation, StrataAiTurn

    sapp.state.platform.assistant_client = Fake(text("a"))
    cid = ask(sc, project, "q")["conversation_id"]
    r = sc.delete(f"/v1/projects/{project['pid']}", headers=project["h"])
    assert r.status_code == 202, r.text
    run(sapp)
    with sapp.state.platform.sessions() as db:
        assert db.get(StrataAiConversation, cid) is None
        assert not db.scalars(select(StrataAiTurn).where(StrataAiTurn.conversation_id == cid)).all()


# ---- 2. checkpoints and approval ----------------------------------------------------------------------

def decide(sc, p, cid, action, decision="approve", headers=None, status=200, **extra):
    body = {"decision": decision, **extra}
    if decision == "approve" and "input_sha256" not in extra:
        body["input_sha256"] = action["input_sha256"]
    r = sc.post(f"/strata/v1/projects/{p['pid']}/assistant/conversations/{cid}/actions/{action['id']}/decision",
                json=body, headers=headers or p["h"])
    assert r.status_code == status, r.text
    return r.json()


MIGRATION = {"name": "create_todos", "query": "create table todos (id int primary key); "
                                              "alter table todos enable row level security"}


def migration_call(id_="toolu_m1"):
    return Resp([{"type": "text", "text": "I'll create the table."},
                 {"type": "tool_use", "id": id_, "name": "apply_migration", "input": MIGRATION}], "tool_use")


def tables(sc, p):
    return [t["name"] for t in sc.get(f"{p['base']}/pg/v1/tables", headers=p["service"]).json()["tables"]]


@needs_pg
def test_a_change_waits_for_approval_and_runs_once_when_approved_days_later(sc, project, sapp):
    from control_plane import clock

    p = project
    fake = Fake(migration_call(), text("Done: todos exists, with row-level security."))
    sapp.state.platform.assistant_client = fake
    out = ask(sc, p, "make me a todos table")
    cid = out["conversation_id"]
    assert out["state"] == "awaiting_approval" and out["reply"] == "I'll create the table."
    [act] = out["actions"]
    assert act["tool"] == "apply_migration" and act["detail"] == MIGRATION["query"] and act["state"] == "awaiting_approval"
    assert "todos" not in tables(sc, p) and len(fake.requests) == 1   # nothing ran, the model wasn't called again
    # Another question can't run past it.
    ask(sc, p, "something else", cid, status=409)
    # Days later, from another device: the conversation shows what waits.
    clock.advance(3 * 86400)
    p = {**p, "h": another_device(sc)}
    conv = sc.get(f"/strata/v1/projects/{p['pid']}/assistant/conversations/{cid}", headers=p["h"]).json()
    assert conv["state"] == "awaiting_approval"
    assert [a["state"] for a in conv["items"][-1]["actions"]] == ["awaiting_approval"]
    lst = sc.get(f"/strata/v1/projects/{p['pid']}/assistant/conversations", headers=p["h"]).json()["items"]
    assert lst[0]["state"] == "awaiting_approval"
    # Approving exactly what was shown runs it and resumes from the saved state.
    done = decide(sc, p, cid, act)
    assert done["resumed"] and done["state"] == "idle" and done["reply"] == "Done: todos exists, with row-level security."
    assert "todos" in tables(sc, p)
    resumed = fake.requests[1]["messages"]
    assert resumed[:len(fake.requests[0]["messages"])] == fake.requests[0]["messages"]  # the same history, appended to
    assert resumed[-1]["content"][0]["tool_use_id"] == "toolu_m1" and "applied" in resumed[-1]["content"][0]["content"]
    # Approving again (a replayed request, another tab) is refused and runs nothing.
    decide(sc, p, cid, act, status=409)
    from control_plane.models import AuditEvent

    with sapp.state.platform.sessions() as db:
        runs = db.scalars(select(AuditEvent).where(AuditEvent.action == "assistant.apply_migration")).all()
        assert len(runs) == 1 and runs[0].details["sql_sha256"]
        assert db.scalars(select(AuditEvent).where(AuditEvent.action == "assistant.action.approve")).all()
    migs = sql(sc, p, "select name, applied_by from strata.migrations")["rows"]
    assert migs == [["create_todos", "assistant"]]


@needs_pg
def test_an_approval_must_match_what_was_shown_and_come_from_the_owner(sc, project, sapp):
    p = project
    sapp.state.platform.assistant_client = Fake(migration_call(), text("ok"))
    out = ask(sc, p, "make me a todos table")
    cid, act = out["conversation_id"], out["actions"][0]
    decide(sc, p, cid, act, input_sha256="0" * 64, status=409)        # not what the person saw
    other = editor_identity(sc, p)
    decide(sc, p, cid, act, headers=other, status=404)                # a teammate can't approve it
    assert "todos" not in tables(sc, p)
    # Rejected: never runs, and the model is told.
    res = decide(sc, p, cid, act, "reject", reason="not now")
    assert res["state"] == "idle" and "todos" not in tables(sc, p)
    decide(sc, p, cid, act, status=409)                               # decided is decided


@needs_pg
def test_an_old_proposal_expires(sc, project, sapp):
    from control_plane import clock

    p = project
    sapp.state.platform.assistant_client = Fake(migration_call(), text("ok"))
    out = ask(sc, p, "make me a todos table")
    clock.advance(15 * 86400)
    p = {**p, "h": another_device(sc)}
    decide(sc, p, out["conversation_id"], out["actions"][0], status=409)
    decide(sc, p, out["conversation_id"], out["actions"][0], "reject")
    assert "todos" not in tables(sc, p)


@needs_pg
def test_a_crash_mid_change_is_detected_and_not_run_again(sc, project, sapp, monkeypatch):
    """The server dies while an approved migration runs (no cleanup at all). The next question
    finds the call still "running": the model is told it was interrupted, and it isn't re-run."""
    from control_plane import clock
    from control_plane.strata import assistant as A
    from control_plane.strata import tools as T

    p = project
    fake = Fake(migration_call())
    sapp.state.platform.assistant_client = fake
    out = ask(sc, p, "make me a todos table")
    cid, act = out["conversation_id"], out["actions"][0]

    class Crash(Exception):  # not a ControlPlaneError: nothing handles it, like a kill
        pass

    calls = []
    real = T.apply_migration

    def dies(*a, **kw):
        calls.append(1)
        raise Crash()

    monkeypatch.setattr(T, "apply_migration", dies)
    monkeypatch.setattr(A, "_release", lambda db, conv: None)   # a killed process cleans nothing up
    with pytest.raises(Crash):
        decide(sc, p, cid, act)
    monkeypatch.undo()
    monkeypatch.setattr(T, "apply_migration", lambda *a, **kw: calls.append(2) or real(*a, **kw))
    # Until the dead process's lease runs out, the conversation is busy.
    ask(sc, p, "did it work?", cid, status=409)
    clock.advance(16 * 60)
    fake.then(text("It was interrupted; let me check the schema first."))
    res = ask(sc, p, "did it work?", cid)
    assert calls == [1] and res["state"] == "idle"                   # never run a second time
    results = fake.requests[-1]["messages"][-2]["content"]
    assert results[0]["tool_use_id"] == "toolu_m1" and results[0]["is_error"] and "interrupted" in results[0]["content"]
    conv = sc.get(f"/strata/v1/projects/{p['pid']}/assistant/conversations/{cid}", headers=p["h"]).json()
    assert conv["items"][1]["actions"][0]["state"] == "interrupted"


@needs_pg
def test_reads_run_at_once_and_a_write_through_execute_sql_waits(sc, project, sapp):
    p = project
    sql(sc, p, "create table notes (id int primary key, body text); insert into notes values (1, 'a')")
    fake = Fake(Resp([{"type": "tool_use", "id": "r1", "name": "execute_sql", "input": {"query": "select count(*) from notes"}},
                      {"type": "tool_use", "id": "w1", "name": "execute_sql",
                       "input": {"query": "insert into notes values (2, 'b')"}}], "tool_use"),
                text("Added."))
    sapp.state.platform.assistant_client = fake
    out = ask(sc, p, "add a note")
    assert out["state"] == "awaiting_approval" and [a["detail"] for a in out["actions"]] == ["insert into notes values (2, 'b')"]
    assert sql(sc, p, "select count(*) from notes")["rows"] == [[1]]
    decide(sc, p, out["conversation_id"], out["actions"][0])
    assert sql(sc, p, "select count(*) from notes")["rows"] == [[2]]
    results = fake.requests[1]["messages"][-1]["content"]
    assert [r["tool_use_id"] for r in results] == ["r1", "w1"] and not any(r.get("is_error") for r in results)
    assert '"rows": [[1]]' in results[0]["content"]


@needs_pg
def test_an_environment_bound_identity_cant_approve(sc, project, sapp):
    from tests.test_threat_model_dataplane import _service_identity

    p = project
    sapp.state.platform.assistant_client = Fake(migration_call())
    out = ask(sc, p, "make me a todos table")
    h, _ = _service_identity(sc, sapp, p)
    decide(sc, p, out["conversation_id"], out["actions"][0], headers=h, status=403)
    assert "todos" not in tables(sc, p)
