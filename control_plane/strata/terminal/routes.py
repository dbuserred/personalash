"""The terminal's transport and storage.

  WS     /strata/v1/projects/{id}/terminal          the interactive terminal
  POST   /strata/v1/projects/{id}/terminal/exec     one command (where WebSockets can't get through)
  POST   /strata/v1/projects/{id}/terminal/complete Tab completion
  GET|PUT|DELETE .../terminal/scripts[/{name}]      saved scripts
  GET|PUT|DELETE .../terminal/variables[/{name}]    script variables (not secret)
  GET|DELETE     .../terminal/history               your own command history in this project

The WebSocket (TM-TERM-3):
  * Origin must be CP_PUBLIC_URL's (or, with none configured, the Host's own origin): a page on
    another site can't open a terminal with the visitor's browser (cross-site WebSocket hijacking);
  * the credential is the dashboard's organization token, sent in the first message, never in the
    URL (which proxies and logs keep), and checked as every API request checks it; the person must
    be able to view the project, and meet the organization's MFA rule;
  * at most 3 open terminals per person (per region with Valkey, else per API process), 15 idle
    minutes, 10 s to authenticate, and messages capped at 64 KB (256 KB for a command, 8 MB with
    an attached file).
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select

from ... import errors, shared
from ...api.deps import CTX, DB
from ...models import StrataTerminalHistory, StrataTerminalScript, StrataTerminalVariable
from . import text as T
from .session import (COMMANDS, HELP, SCRIPT_MAX_BYTES, SCRIPT_NAME, VAR_NAME, CommandError, Output, Session)

router = APIRouter(prefix="/strata/v1", tags=["strata"])

AUTH_TIMEOUT_S = 10
IDLE_S = 15 * 60
MAX_TERMINALS = 3            # open terminals per person (per region with Valkey, else per API process)
MAX_MESSAGE = 64 * 1024
MAX_EXEC = 256 * 1024       # a command line (SQL up to 100k characters, JSON-escaped)
MAX_MESSAGE_WITH_FILE = 8 * 1024 ** 2
COMMANDS_PER_MINUTE = 120    # per person (script lines count), likewise
HISTORY_KEEP = 500           # lines per person and project
MAX_SCRIPTS = 100
MAX_VARIABLES = 100
ABANDONED_MAX = 2            # commands stopped with Ctrl+C still finishing on the server


class _Rate(shared.Window):
    def take(self, key: str) -> bool:
        return super().take(key, COMMANDS_PER_MINUTE, 60)


# Per person, across the region's replicas with CP_VALKEY_URL (control_plane/shared.py), else per
# API process. `rate.hits` and `_open` are this process's own state.
rate = _Rate("term.cmds")
_terminals = shared.Semaphore("term.open")
_open = _terminals.slots
TERMINAL_TTL_S = 90          # an open terminal's slot, renewed every TERMINAL_TTL_S / 3 while it is open


def origin_ok(origin: str | None, public_url: str, host: str | None) -> bool:
    if not origin:
        return False
    try:
        o = urlsplit(origin)
    except ValueError:
        return False
    if o.scheme not in ("http", "https") or not o.netloc:
        return False
    if public_url:
        p = urlsplit(public_url)
        return (o.scheme, o.netloc.lower()) == (p.scheme, p.netloc.lower())
    return o.netloc.lower() == (host or "").lower()


def authorize(db, platform, token: str, project_id: str, client_ip: str | None, *, request_id: str):
    """The terminal's credential check: the token as every API request checks it, a person (not an
    agent, a service or the platform), one who can view the project, from a network the tenant
    allows, meeting the organization's MFA rule. Returns (ctx, project)."""
    from ...api.projects import _project_for
    from ...authz import VIEWER, authenticate
    from ...models import Tenant
    from ...versions import network_of
    from ..accounts import require_member_mfa

    if not token or len(token) > 4096:
        raise errors.Unauthorized("sign in first")
    ctx = authenticate(db, platform.signer, token, admin_token=platform.settings.admin_token, client="terminal",
                       request_id=request_id, correlation_id=None)
    if ctx.kind != "user" or ctx.is_delegated:
        raise errors.Forbidden("the terminal is for people signed in to the dashboard")
    import dataclasses

    ctx = dataclasses.replace(ctx, network=network_of(client_ip, platform.settings.private_networks))
    tenant = db.get(Tenant, ctx.tenant_id) if ctx.tenant_id else None
    if tenant is not None and tenant.policy.get("management_access") == "private_only" and ctx.network != "private":
        raise errors.Forbidden("this tenant accepts management requests only through its private endpoint")
    proj = _project_for(db, ctx, project_id, VIEWER, "project.read")
    require_member_mfa(db, proj.tenant_id, ctx.principal_id)
    from ...iam.enforce import check as iam_check

    ctx = dataclasses.replace(ctx, source_ip=client_ip)
    iam_check(db, ctx, "terminal.open", tenant_id=proj.tenant_id, project_id=proj.id)  # strata:UseTerminal
    return ctx, proj


def history_owner(db, ctx) -> str:
    """Whose history a command goes into: the person (principal); for an AWS IAM sign-in, the AWS
    session identity, never the trust binding everyone signing in through it shares (TM-AI-6)."""
    from ...iam.enforce import aws_session_owner

    return aws_session_owner(db, ctx) or ctx.principal_id


def _remember(app, ctx, project_id: str, line: str) -> None:
    """Keep the line (redacted, never its output) in the person's history, capped. A line that
    starts with a space isn't kept (like a shell's ignorespace)."""
    if not line.strip() or line.startswith(" "):
        return
    with app.state.platform.sessions() as db:
        who = history_owner(db, ctx)
        db.add(StrataTerminalHistory(tenant_id=ctx.tenant_id, project_id=project_id, principal_id=who,
                                     command=T.redact(line.strip())[:2000]))
        db.flush()
        keep = db.scalars(select(StrataTerminalHistory.id).where(
            StrataTerminalHistory.principal_id == who, StrataTerminalHistory.project_id == project_id)
            .order_by(StrataTerminalHistory.id.desc()).offset(HISTORY_KEEP).limit(1)).first()
        if keep is not None:
            db.execute(delete(StrataTerminalHistory).where(
                StrataTerminalHistory.principal_id == who, StrataTerminalHistory.project_id == project_id,
                StrataTerminalHistory.id <= keep).execution_options(synchronize_session=False))
        db.commit()


def _history(db, principal_id: str, project_id: str, limit: int) -> list[str]:
    rows = db.scalars(select(StrataTerminalHistory.command).where(
        StrataTerminalHistory.principal_id == principal_id, StrataTerminalHistory.project_id == project_id)
        .order_by(StrataTerminalHistory.id.desc()).limit(limit)).all()
    return list(reversed(rows))


def _base_url(url) -> str:
    scheme = {"ws": "http", "wss": "https"}.get(url.scheme, url.scheme)
    return f"{scheme}://{url.netloc}"


async def _exec(session: Session, ctx, line: str, out: Output, file: dict | None) -> bool:
    from fastapi.concurrency import run_in_threadpool

    if not await run_in_threadpool(rate.take, ctx.principal_id):
        await out("error: too many commands in the last minute; wait a moment", "err")
        return False
    ok = await session.run_line(line, out, file=file)
    try:
        await run_in_threadpool(_remember, session.app, ctx, session.pid, line)
    except Exception:  # noqa: BLE001 - history is a convenience
        pass
    if line.strip():
        from ..inactivity import touch

        await run_in_threadpool(touch, session.app.state.platform, session.pid, "terminal")  # never raises
    return ok


# ---- the WebSocket -----------------------------------------------------------------------------------

@router.websocket("/projects/{project_id}/terminal")
async def terminal_ws(websocket: WebSocket, project_id: str):
    from fastapi.concurrency import run_in_threadpool

    from ...clientip import client_ip

    app = websocket.app
    platform = app.state.platform
    if not origin_ok(websocket.headers.get("origin"), platform.settings.public_url, websocket.headers.get("host")):
        await websocket.close(code=4403)  # before accepting: the handshake is refused (403)
        return
    await websocket.accept()
    ip = client_ip(websocket, platform.settings.trusted_proxy_cidrs, platform.settings.origin_secret)
    send_lock = asyncio.Lock()

    async def send(ev: dict):
        async with send_lock:
            try:
                await websocket.send_text(json.dumps(ev, default=str))
            except Exception:  # noqa: BLE001 - the browser went away
                pass

    async def refuse(code: int, message: str):
        await send({"type": "error", "message": message})
        try:
            await websocket.close(code=code)
        except Exception:  # noqa: BLE001
            pass

    try:
        first = json.loads(await asyncio.wait_for(websocket.receive_text(), AUTH_TIMEOUT_S))
    except (asyncio.TimeoutError, ValueError, WebSocketDisconnect, KeyError, RuntimeError):
        await refuse(4401, "authenticate first")
        return
    if not isinstance(first, dict) or first.get("type") != "auth":
        await refuse(4401, "authenticate first")
        return

    def check(token):
        with platform.sessions() as db:
            ctx, proj = authorize(db, platform, str(token or ""), project_id, ip, request_id=uuid.uuid4().hex)
            db.commit()
            return ctx, proj.name, _history(db, history_owner(db, ctx), project_id, 200)

    try:
        ctx, pname, hist = await run_in_threadpool(check, first.get("token"))
    except errors.ControlPlaneError as exc:
        await refuse(4401 if exc.status_code == 401 else 4403, exc.message)
        return
    held = await run_in_threadpool(_terminals.acquire, ctx.principal_id, MAX_TERMINALS, TERMINAL_TTL_S)
    if held is None:
        await refuse(4429, f"you have {MAX_TERMINALS} terminals open already; close one first")
        return

    async def keep_slot():  # a pod that dies can't hold the slot past its TTL
        while True:
            await asyncio.sleep(TERMINAL_TTL_S / 3)
            await run_in_threadpool(held.renew)

    keeper = asyncio.ensure_future(keep_slot())
    session = Session(app, project_id=project_id, token=str(first["token"]), principal_id=ctx.principal_id,
                      tenant_id=ctx.tenant_id, client_ip=ip, base_url=_base_url(websocket.url))
    session.project = {"name": pname}
    running: dict = {}
    abandoned: set = set()
    try:
        await send({"type": "ready", "prompt": session.prompt(), "history": hist, "commands": COMMANDS,
                    "help": [list(h) for h in HELP], "project": pname})
        while True:
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), IDLE_S)
            except asyncio.TimeoutError:
                if running:
                    continue
                await refuse(4408, "closed after 15 idle minutes")
                return
            if len(raw) > MAX_MESSAGE_WITH_FILE:
                await refuse(1009, "message too large")
                return
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            kind = msg.get("type")
            limit = MAX_MESSAGE if kind != "exec" else MAX_MESSAGE_WITH_FILE if msg.get("file") else MAX_EXEC
            if len(raw) > limit:
                await refuse(1009, "message too large")
                return
            if kind == "ping":
                await send({"type": "pong"})
            elif kind == "auth":
                # A fresh token (the dashboard's expire hourly): the same person only.
                try:
                    ctx2, _, _ = await run_in_threadpool(check, msg.get("token"))
                except errors.ControlPlaneError as exc:
                    await refuse(4401, exc.message)
                    return
                if ctx2.principal_id != ctx.principal_id:
                    await refuse(4401, "a terminal stays with the person who opened it")
                    return
                session.token = str(msg["token"])
            elif kind == "complete":
                async def do_complete(m=msg):
                    try:
                        r = await session.complete(str(m.get("line") or "")[:2000])
                    except Exception:  # noqa: BLE001 - completion is best effort
                        r = {"start": 0, "items": []}
                    await send({"type": "completions", "id": m.get("id"), **r})
                asyncio.ensure_future(do_complete())
            elif kind == "cancel":
                for cid, (task, out) in list(running.items()):
                    out.closed = True  # nothing more from it reaches the screen
                    task.cancel()
                    abandoned.add(task)
                    running.pop(cid, None)
                    await send({"type": "done", "id": cid, "ok": False, "cancelled": True, "prompt": session.prompt()})
            elif kind == "exec":
                cid = msg.get("id")
                for t in [t for t in abandoned if t.done()]:
                    abandoned.discard(t)
                if running:
                    await send({"type": "out", "id": cid, "style": "err", "text": "a command is running (Ctrl+C stops it)"})
                    await send({"type": "done", "id": cid, "ok": False, "prompt": session.prompt()})
                    continue
                if len(abandoned) >= ABANDONED_MAX:
                    await send({"type": "out", "id": cid, "style": "err",
                                "text": "stopped commands are still finishing on the server; try again in a few seconds"})
                    await send({"type": "done", "id": cid, "ok": False, "prompt": session.prompt()})
                    continue
                file = msg.get("file") if isinstance(msg.get("file"), dict) else None
                out = Output(send, cid, session.allow)

                async def go(line=str(msg.get("line") or ""), out=out, cid=cid, file=file):
                    t0 = time.perf_counter()
                    ok = False
                    try:
                        ok = await _exec(session, ctx, line, out, file)
                    except asyncio.CancelledError:
                        raise
                    except Exception:  # noqa: BLE001 - never leave the prompt hanging
                        import logging

                        logging.getLogger("control_plane.strata.terminal").exception("terminal command failed")
                        await out("error: something went wrong running that command", "err")
                    finally:
                        if running.get(cid, (None,))[0] is asyncio.current_task():
                            running.pop(cid, None)
                            await send({"type": "done", "id": cid, "ok": ok, "prompt": session.prompt(),
                                        "elapsed_ms": round((time.perf_counter() - t0) * 1000)})

                task = asyncio.ensure_future(go())
                running[cid] = (task, out)
    except WebSocketDisconnect:
        pass
    finally:
        for task, out in running.values():
            out.closed = True
            task.cancel()
        keeper.cancel()
        held.release()  # synchronously: it happens even if this task is being cancelled
        await session.close()


# ---- one command per POST ------------------------------------------------------------------------------

class FileIn(BaseModel):
    name: str = Field(default="file", max_length=255)
    type: str | None = Field(default=None, max_length=200)
    b64: str = Field(max_length=7 * 1024 ** 2)


class ExecIn(BaseModel):
    line: str = Field(max_length=110_000)
    file: FileIn | None = None
    state: dict = {}


def _bearer(request: Request) -> str:
    a = request.headers.get("authorization") or ""
    return a[7:].strip() if a.lower().startswith("bearer ") else ""


@router.post("/projects/{project_id}/terminal/exec")
async def terminal_exec(project_id: str, body: ExecIn, request: Request):
    """One command, for clients that can't hold a WebSocket open. The same interpreter and checks;
    the terminal's settings (branch, expanded display) travel in `state`. No Ctrl+C: a command
    runs to its deadline."""
    from fastapi.concurrency import run_in_threadpool

    platform = request.app.state.platform
    token = _bearer(request)

    def check():
        with platform.sessions() as db:
            ctx, proj = authorize(db, platform, token, project_id, request.state.client_ip,
                                  request_id=request.state.request_id)
            db.commit()
            return ctx, proj.name

    ctx, pname = await run_in_threadpool(check)
    events: list[dict] = []

    async def collect(ev):
        events.append(ev)

    session = Session(request.app, project_id=project_id, token=token, principal_id=ctx.principal_id,
                      tenant_id=ctx.tenant_id, client_ip=request.state.client_ip, base_url=_base_url(request.url),
                      state=body.state if isinstance(body.state, dict) else {})
    session.project = {"name": pname}
    try:
        out = Output(collect, None, session.allow)
        ok = await _exec(session, ctx, body.line, out, body.file.model_dump() if body.file else None)
    finally:
        await session.close()
    return {"ok": ok, "events": events, "state": session.state(), "prompt": session.prompt()}


class CompleteIn(BaseModel):
    line: str = Field(max_length=2000)
    state: dict = {}


@router.post("/projects/{project_id}/terminal/complete")
async def terminal_complete(project_id: str, body: CompleteIn, request: Request):
    from fastapi.concurrency import run_in_threadpool

    platform = request.app.state.platform
    token = _bearer(request)

    def check():
        with platform.sessions() as db:
            ctx, _ = authorize(db, platform, token, project_id, request.state.client_ip,
                               request_id=request.state.request_id)
            db.commit()
            return ctx

    ctx = await run_in_threadpool(check)
    session = Session(request.app, project_id=project_id, token=token, principal_id=ctx.principal_id,
                      tenant_id=ctx.tenant_id, client_ip=request.state.client_ip, base_url=_base_url(request.url),
                      state=body.state if isinstance(body.state, dict) else {})
    try:
        return await session.complete(body.line)
    except (CommandError, errors.ControlPlaneError):
        return {"start": 0, "items": []}
    finally:
        await session.close()


# ---- scripts, variables, history ------------------------------------------------------------------------

def _proj(db, ctx, project_id: str, level: int, action: str):
    from ...api.projects import _project_for

    return _project_for(db, ctx, project_id, level, action)


def _script_view(s: StrataTerminalScript, body: bool = False) -> dict:
    out = {"name": s.name, "bytes": len(s.body.encode()), "lines": len(s.body.splitlines()),
           "updated_at": s.updated_at.isoformat(), "created_at": s.created_at.isoformat()}
    if body:
        out["body"] = s.body
    return out


@router.get("/projects/{project_id}/terminal/scripts")
def list_scripts(project_id: str, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _proj(db, ctx, project_id, VIEWER, "project.read")
    rows = db.scalars(select(StrataTerminalScript).where(StrataTerminalScript.project_id == proj.id)
                      .order_by(StrataTerminalScript.name))
    return {"items": [_script_view(s) for s in rows]}


def _script(db, proj, name: str) -> StrataTerminalScript | None:
    return db.scalars(select(StrataTerminalScript).where(StrataTerminalScript.project_id == proj.id,
                                                         StrataTerminalScript.name == name)).first()


@router.get("/projects/{project_id}/terminal/scripts/{name}")
def get_script(project_id: str, name: str, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _proj(db, ctx, project_id, VIEWER, "project.read")
    s = _script(db, proj, name)
    if s is None:
        raise errors.NotFound(f"no script {name[:64]!r}")
    return _script_view(s, body=True)


class ScriptIn(BaseModel):
    body: str = Field(max_length=SCRIPT_MAX_BYTES)


@router.put("/projects/{project_id}/terminal/scripts/{name}")
def save_script(project_id: str, name: str, body: ScriptIn, db: DB, ctx: CTX):
    from ...authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "project.update")
    if not SCRIPT_NAME.match(name):
        raise errors.InvalidRequest("script names are lowercase letters, digits, ., - and _ (up to 64)")
    if len(body.body.encode()) > SCRIPT_MAX_BYTES:
        raise errors.InvalidRequest(f"scripts are at most {SCRIPT_MAX_BYTES // 1024} KB")
    s = _script(db, proj, name)
    if s is None:
        n = db.scalar(select(func.count()).select_from(StrataTerminalScript)
                      .where(StrataTerminalScript.project_id == proj.id))
        if n >= MAX_SCRIPTS:
            raise errors.QuotaExceeded(f"at most {MAX_SCRIPTS} scripts per project")
        s = StrataTerminalScript(tenant_id=proj.tenant_id, project_id=proj.id, name=name, body=body.body,
                                 created_by=ctx.principal_id, updated_by=ctx.principal_id)
        db.add(s)
    else:
        s.body, s.updated_by = body.body, ctx.principal_id
    import hashlib

    audit(db, ctx, "terminal.script.save", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", name=name,
          sha256=hashlib.sha256(body.body.encode()).hexdigest(), bytes=len(body.body.encode()))
    db.commit()
    return _script_view(s, body=True)


@router.delete("/projects/{project_id}/terminal/scripts/{name}")
def delete_script(project_id: str, name: str, db: DB, ctx: CTX):
    from ...authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "project.update")
    s = _script(db, proj, name)
    if s is None:
        raise errors.NotFound(f"no script {name[:64]!r}")
    db.delete(s)
    audit(db, ctx, "terminal.script.delete", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", name=name)
    db.commit()
    return {"deleted": name}


@router.get("/projects/{project_id}/terminal/variables")
def list_variables(project_id: str, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _proj(db, ctx, project_id, VIEWER, "project.read")
    rows = db.scalars(select(StrataTerminalVariable).where(StrataTerminalVariable.project_id == proj.id)
                      .order_by(StrataTerminalVariable.name))
    return {"items": [{"name": v.name, "value": v.value, "updated_at": v.updated_at.isoformat()} for v in rows]}


class VariableIn(BaseModel):
    value: str = Field(max_length=1000)


@router.put("/projects/{project_id}/terminal/variables/{name}")
def set_variable(project_id: str, name: str, body: VariableIn, db: DB, ctx: CTX):
    from ...authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "project.update")
    if not VAR_NAME.match(name):
        raise errors.InvalidRequest("variable names are UPPER_CASE letters, digits and _")
    if "\n" in body.value or "\r" in body.value or "\x00" in body.value:
        raise errors.InvalidRequest("a variable is one line")
    # Script variables are stored and shown in plain text: a value that looks like a key, a token or
    # a password is refused (TM-TERM-4).
    if T.redact(body.value) != body.value or T.redact(f"{name.lower()}={body.value}") != f"{name.lower()}={body.value}":
        raise errors.InvalidRequest("that looks like a secret; script variables aren't for secrets",
                                    next_step="Keep keys and passwords out of scripts.")
    v = db.scalars(select(StrataTerminalVariable).where(StrataTerminalVariable.project_id == proj.id,
                                                        StrataTerminalVariable.name == name)).first()
    if v is None:
        n = db.scalar(select(func.count()).select_from(StrataTerminalVariable)
                      .where(StrataTerminalVariable.project_id == proj.id))
        if n >= MAX_VARIABLES:
            raise errors.QuotaExceeded(f"at most {MAX_VARIABLES} variables per project")
        v = StrataTerminalVariable(tenant_id=proj.tenant_id, project_id=proj.id, name=name, value=body.value,
                                   updated_by=ctx.principal_id)
        db.add(v)
    else:
        v.value, v.updated_by = body.value, ctx.principal_id
    audit(db, ctx, "terminal.variable.set", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", name=name)
    db.commit()
    return {"name": name, "value": body.value}


@router.delete("/projects/{project_id}/terminal/variables/{name}")
def delete_variable(project_id: str, name: str, db: DB, ctx: CTX):
    from ...authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "project.update")
    v = db.scalars(select(StrataTerminalVariable).where(StrataTerminalVariable.project_id == proj.id,
                                                        StrataTerminalVariable.name == name)).first()
    if v is None:
        raise errors.NotFound(f"no variable {name[:64]!r}")
    db.delete(v)
    audit(db, ctx, "terminal.variable.delete", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", name=name)
    db.commit()
    return {"deleted": name}


@router.get("/projects/{project_id}/terminal/history")
def get_history(project_id: str, db: DB, ctx: CTX, limit: int = 200):
    from ...authz import VIEWER

    proj = _proj(db, ctx, project_id, VIEWER, "project.read")
    return {"items": _history(db, history_owner(db, ctx), proj.id, max(1, min(limit, HISTORY_KEEP)))}


@router.delete("/projects/{project_id}/terminal/history")
def clear_history(project_id: str, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _proj(db, ctx, project_id, VIEWER, "project.read")
    db.execute(delete(StrataTerminalHistory).where(StrataTerminalHistory.principal_id == history_owner(db, ctx),
                                                   StrataTerminalHistory.project_id == proj.id))
    db.commit()
    return {"cleared": True}


def purge(db, project_id: str) -> None:
    """A deleted project's scripts, variables and history."""
    for model in (StrataTerminalScript, StrataTerminalVariable, StrataTerminalHistory):
        db.execute(delete(model).where(model.project_id == project_id).execution_options(synchronize_session=False))
