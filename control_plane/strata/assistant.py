"""The dashboard's AI assistant: Claude, with read-only tools on the project.

It looks before it answers (tables, read-only SQL, advisors, logs) and never changes anything
itself: a change comes back as a SQL proposal the person reviews and runs in the SQL editor.
It runs on the Messages API with a short tool loop here in the control plane, where the
project's database is reachable.

Configuration: ANTHROPIC_API_KEY (from the deployment's secret). Without it the assistant
answers 503 and the dashboard says it isn't set up. CP_STRATA_ASSISTANT_MODEL overrides the
model (default claude-opus-5-5).

The conversation lives in the browser: each request carries the messages so far, exactly as
returned last time (thinking and fallback blocks included, as the API requires), and gets them
back with the new turn appended.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections import deque

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from .. import errors
from ..api.deps import CTX, DB
from .agents import READ_TOOLS, call_tool

router = APIRouter(prefix="/strata/v1", tags=["strata"])
log = logging.getLogger("control_plane.strata.assistant")
SECRET = re.compile(r"(sk-ant-[A-Za-z0-9_\-]+|Bearer\s+\S+)")

MAX_ROUNDS = 8            # model calls per question
MAX_HISTORY_BYTES = 400_000
PER_PROJECT_PER_HOUR = 60

SYSTEM = """You are the assistant in Strata's dashboard. Strata gives each project a Postgres database \
with a REST API generated from the tables in the public schema, end-user auth (auth.users, auth.uid() in \
row-level security policies) and file storage (storage.buckets, storage.objects).

Look before you answer: use list_tables, execute_sql (read-only), get_advisors and get_logs to ground \
what you say in this project's actual schema and data. Keep queries small (add LIMIT).

The person's tables are in public. The auth, storage and strata schemas are Strata's own, and schemas \
starting with _cp_ (and pg_catalog, information_schema) belong to the platform: don't list or discuss \
them unless the person asks about them, and never propose changes to them.

You never change anything yourself. When the person wants a change (create or alter a table, add a \
policy, insert or fix data), call propose_sql with the exact SQL and a short title; they review it and \
run it in the SQL editor. New tables should enable row-level security and come with a policy.

Answer briefly and concretely. Use markdown code blocks for SQL and code. Never reveal the service_role \
key; the anon key is fine to share."""

PROPOSE = ("propose_sql", "Propose SQL that changes the project, for the person to review and run. It is not run.",
           {"title": {"type": "string", "description": "What the SQL does, in a few words."},
            "sql": {"type": "string", "description": "The SQL to run."}}, ["title", "sql"])
ASSISTANT_TOOLS = [t for t in READ_TOOLS if t[0] != "get_project_info"] + [PROPOSE]
ASSISTANT_NAMES = frozenset(t[0] for t in ASSISTANT_TOOLS)  # what the model may call, nothing else
TERADATA = """

This project's Elastic Compute is a Teradata Vantage system, reached with the teradata_* tools \
(read-only: you can't change it either; propose Teradata SQL in a code block instead of propose_sql, which \
is for the project's Postgres). Before writing any native Teradata function or table operator, load its \
syntax with teradata_get_syntax_help (start with topic 'guidelines'); summarize in-database rather than \
pulling rows."""


def _tools(teradata: str) -> list[tuple]:
    """The assistant's tools: the read-only ones, propose_sql, and the read-only teradata_* tools
    when the project's Elastic Compute has a Teradata system attached (TD.availability "on")."""
    from . import teradata as TD

    return ASSISTANT_TOOLS + (TD.specs("on", write=False) if teradata == "on" else [])


def _anthropic_tools(teradata: str = "off") -> list[dict]:
    out = []
    for name, desc, props, required in _tools(teradata):
        tool = {"name": name, "description": desc,
                "input_schema": {"type": "object", "properties": props, "required": required,
                                 "additionalProperties": False}}
        if set(required) == set(props):
            tool["strict"] = True  # every field required: the input is guaranteed to match
        out.append(tool)
    return out


class _Limiter:
    def __init__(self):
        self.hits: dict[str, deque] = {}
        self.lock = threading.Lock()

    def take(self, key: str) -> bool:
        now = time.monotonic()
        with self.lock:
            q = self.hits.setdefault(key, deque())
            while q and now - q[0] > 3600:
                q.popleft()
            if len(q) >= PER_PROJECT_PER_HOUR:
                return False
            q.append(now)
            return True


_limiter = _Limiter()


def _client(request: Request):
    p = request.app.state.platform
    injected = getattr(p, "assistant_client", None)  # tests
    if injected is not None:
        return injected
    if not p.settings.anthropic_api_key:
        raise errors.Unavailable("the AI assistant isn't set up on this server",
                                 next_step="An operator adds an Anthropic API key (deploy.sh assistant-key).")
    import anthropic

    return anthropic.Anthropic(api_key=p.settings.anthropic_api_key, max_retries=2, timeout=120.0)


class AskIn(BaseModel):
    prompt: str = Field(min_length=1, max_length=8000)
    messages: list[dict] = []


def _valid_history(messages: list[dict]) -> list[dict]:
    if len(json.dumps(messages)) > MAX_HISTORY_BYTES:
        raise errors.InvalidRequest("this conversation is too long", next_step="Start a new conversation.")
    for m in messages:
        if not isinstance(m, dict) or m.get("role") not in ("user", "assistant") or "content" not in m:
            raise errors.InvalidRequest("the conversation history is malformed", next_step="Start a new conversation.")
    return list(messages)


def _api_message(exc) -> str:
    body = getattr(exc, "body", None)
    msg = body.get("error", {}).get("message") if isinstance(body, dict) else None
    return SECRET.sub("[redacted]", str(msg or getattr(exc, "message", "") or exc))[:300]


def _block(b) -> dict:
    # by_alias: some fields' wire names aren't Python names (a fallback block's "from" is from_).
    return b.model_dump(mode="json", exclude_none=True, by_alias=True) if hasattr(b, "model_dump") else dict(b)


@router.post("/projects/{project_id}/assistant")
def ask(project_id: str, body: AskIn, request: Request, db: DB, ctx: CTX):
    """One question to the assistant. Editors only: it reads the project's data."""
    from ..api.projects import _project_for
    from ..authz import EDITOR, audit
    from .dataplane import project_db_waiting

    from .dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, EDITOR, "project.read")
    # The assistant's tools read the project's main branch: production's data (TM-AI-2).
    require_production_scope(db, ctx, proj, "project.read")
    client = _client(request)
    if not _limiter.take(proj.id):
        raise errors.Throttled("the assistant has answered a lot for this project in the last hour", retry_after=600,
                               next_step="Try again in a few minutes.")
    pdb = project_db_waiting(request, db, proj.id)
    from . import teradata as TD

    td = TD.availability(db, proj.id)
    tools, names = _anthropic_tools(td), frozenset(t[0] for t in _tools(td))
    system = SYSTEM + (TERADATA if td == "on" else "")
    model = request.app.state.platform.settings.strata_assistant_model
    messages = _valid_history(body.messages) + [{"role": "user", "content": body.prompt}]
    steps, proposals, reply, usage = [], [], "", {"input_tokens": 0, "output_tokens": 0, "cache_read_input_tokens": 0}
    import anthropic

    for _ in range(MAX_ROUNDS):
        try:
            resp = client.beta.messages.create(
                model=model, max_tokens=16000,
                betas=["server-side-fallback-2026-07-01", "thinking-binding-controls-2026-08-01"],
                fallbacks="default",
                # A thinking block is bound to the conversation that produced it, system prompt and
                # tools included. When a deploy changes either, an older conversation's thinking no
                # longer matches: drop it (text and tool calls stay) instead of failing the question.
                thinking={"type": "adaptive", "block_binding": {"prefix_mismatch_behavior": "drop_block"}},
                output_config={"effort": "medium"},
                cache_control={"type": "ephemeral"},
                system=system, tools=tools, messages=messages)
        except anthropic.RateLimitError:
            raise errors.Throttled("the AI service is busy", retry_after=30, next_step="Try again shortly.") from None
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as exc:
            log.warning("assistant: the AI service rejected the API key (%s, request id %s)", exc.status_code,
                        getattr(exc, "request_id", None))
            raise errors.Unavailable("the AI service rejected this server's API key", retry_after=60,
                                     next_step="An operator sets a valid key: deploy.sh assistant-key.") from None
        except anthropic.BadRequestError as exc:
            # The request itself was refused: the API's message says why (it never quotes the key).
            detail = _api_message(exc)
            log.warning("assistant: the AI service refused the request (400, request id %s): %s",
                        getattr(exc, "request_id", None), detail)
            raise errors.InvalidRequest(f"the AI service couldn't use this request: {detail}",
                                        next_step="Start a new conversation and ask again.") from None
        except anthropic.APIStatusError as exc:
            log.warning("assistant: the AI service answered %s (request id %s): %s", exc.status_code,
                        getattr(exc, "request_id", None), _api_message(exc))
            raise errors.Unavailable(f"the AI service answered {exc.status_code}", retry_after=10) from None
        except anthropic.APITimeoutError:
            log.warning("assistant: the AI service timed out")
            raise errors.Unavailable("the AI service took too long to answer", retry_after=10,
                                     next_step="Try again, or ask a narrower question.") from None
        except anthropic.APIConnectionError as exc:
            # The operator needs the real cause (DNS, TLS, egress); the person sees a plain message.
            cause, chain = exc, []
            while cause is not None and len(chain) < 5:
                # Never log a credential: HTTP libraries quote bad header values, keys included.
                chain.append(SECRET.sub("[redacted]", f"{type(cause).__name__}: {cause}")[:300])
                cause = cause.__cause__ or cause.__context__
            log.warning("assistant: the AI service can't be reached: %s", " <- ".join(chain))
            raise errors.Unavailable("the AI service can't be reached", retry_after=10,
                                     next_step="An operator can see why in the control plane's logs.") from None
        dropped = [t for t in (getattr(resp, "input_transformations", None) or [])]
        if dropped:
            log.info("assistant: %d earlier thinking block(s) no longer matched this conversation and were dropped",
                     len(dropped))
        u = getattr(resp, "usage", None)
        for k in usage:
            usage[k] += int(getattr(u, k, 0) or 0)
        messages.append({"role": "assistant", "content": [_block(b) for b in resp.content]})
        if resp.stop_reason == "refusal":
            reply = "I can't help with that request."
            break
        if resp.stop_reason != "tool_use":
            reply = "\n\n".join(b.text for b in resp.content if getattr(b, "type", "") == "text").strip()
            break
        results = []
        for b in resp.content:
            if getattr(b, "type", "") != "tool_use":
                continue
            args = b.input if isinstance(b.input, dict) else {}
            try:
                if b.name not in names:
                    raise errors.NotFound(f"unknown tool {b.name}")
                if b.name == "propose_sql":
                    sql, title = str(args.get("sql") or ""), str(args.get("title") or "Proposed change")
                    proposals.append({"title": title[:200], "sql": sql})
                    out, ok = {"proposed": True, "note": "Shown to the person to review and run."}, True
                else:
                    out, ok = call_tool(request, db, pdb, proj, b.name, args, mode="read_only",
                                        actor="assistant", environment_id=ctx.environment_id), True
            except errors.ControlPlaneError as exc:
                out, ok = {"error": exc.message}, False
            steps.append({"tool": b.name, "input": args, "ok": ok})
            from .tools import clip

            text = out["text"] if ok and b.name == "teradata_get_syntax_help" else clip(out)  # a page, whole
            results.append({"type": "tool_result", "tool_use_id": b.id, "content": text,
                            **({} if ok else {"is_error": True})})
        messages.append({"role": "user", "content": results})
    else:
        reply = "I ran out of steps on this one. Ask a narrower question, or continue the conversation."
    audit(db, ctx, "assistant.ask", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          steps=len(steps), proposals=len(proposals), **usage)
    db.commit()
    return {"reply": reply, "proposals": proposals, "steps": steps, "messages": messages, "usage": usage,
            "model": model}


@router.get("/assistant")
def assistant_status(request: Request):
    p = request.app.state.platform
    return {"enabled": bool(p.settings.anthropic_api_key or getattr(p, "assistant_client", None)),
            "model": p.settings.strata_assistant_model}
