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
