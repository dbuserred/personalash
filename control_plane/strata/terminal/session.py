"""The terminal's command interpreter.

It is not a shell. A line is split into words (quotes work; nothing else of a shell does: no
variables, globbing, pipes, redirection or command substitution) and its first word picks one of the
commands below. Nothing is ever passed to a subprocess or an OS shell (TM-TERM-1).

Every command is a client of Strata's own HTTP API, called in-process (ASGI) with the person's own
organization token and their client address: the same routes, authorization (viewer, editor, owner;
require_production_scope; an organization's MFA rule), rate limits, audit events and caps as the
dashboard and the API, so the terminal can do exactly what that person could do with curl, and no
more (TM-TERM-2). The project's service_role key, which the data-plane commands (sql, tables, rest,
auth, storage) need, is fetched through the same audited, editor-only route the SQL editor uses, kept
in this session's memory and never sent to the browser unless asked for with `keys --reveal`.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
import time
import uuid
from typing import Awaitable, Callable

from ... import errors
from . import text as T

MAX_OUTPUT_BYTES = 1024 ** 2     # of text per command; the rest is dropped with a note
MAX_OUTPUT_LINES = 10_000
MAX_LINE = 110_000               # characters of one command line (SQL up to 100k)
MAX_FILE = 5 * 1024 ** 2         # an uploaded or downloaded file
SCRIPT_MAX_BYTES = 64 * 1024
SCRIPT_MAX_LINES = 1000          # lines one `run` executes, nested scripts included
SCRIPT_MAX_DEPTH = 3
DEADLINES = {"default": 60.0, "ai": 150.0, "run": 600.0, "dbt": 900.0, "logs": 600.0, "branch": 180.0, "aws": 90.0,
             "functions": 120.0}
TAIL_EVERY_S = 2.0

Emit = Callable[[dict], Awaitable[None]]


class CommandError(Exception):
    def __init__(self, message: str, next_step: str | None = None, status: int | None = None):
        super().__init__(message)
        self.message, self.next_step, self.status = message, next_step, status


class Output:
    """A command's output, bounded (MAX_OUTPUT_BYTES, MAX_OUTPUT_LINES) and redacted on the way
    out (TM-TERM-4): only text a command marks `raw` (what --reveal asked for) skips redaction."""

    def __init__(self, emit: Emit, cid, allow: Callable[[], tuple] = tuple):
        self.emit, self.cid, self.allow = emit, cid, allow  # allow(): values that may stay (the anon key)
        self.bytes = self.lines = 0
        self.truncated = self.closed = False

    async def __call__(self, s: str = "", style: str | None = None, *, raw: bool = False) -> None:
        if self.closed or self.truncated:
            return
        s = str(s)
        if not raw:
            s = T.redact(s, tuple(self.allow()))
        n, nl = len(s.encode()), s.count("\n") + 1
        if self.bytes + n > MAX_OUTPUT_BYTES or self.lines + nl > MAX_OUTPUT_LINES:
            room_b, room_l = MAX_OUTPUT_BYTES - self.bytes, MAX_OUTPUT_LINES - self.lines
            cut = "\n".join(s.split("\n")[:max(0, room_l)])
            cut = cut.encode()[:max(0, room_b)].decode("utf-8", "ignore")
            if cut:
                await self.emit({"type": "out", "id": self.cid, "text": cut, "style": style})
            self.truncated = True
            await self.emit({"type": "out", "id": self.cid, "style": "warn",
                             "text": f"… output stopped at {MAX_OUTPUT_LINES} lines or {MAX_OUTPUT_BYTES // 1024} KB"})
            return
        self.bytes, self.lines = self.bytes + n, self.lines + nl
        await self.emit({"type": "out", "id": self.cid, "text": s, "style": style})

    async def event(self, ev: dict) -> None:
        if not self.closed:
            await self.emit({**ev, "id": self.cid})


# ---- the commands' help --------------------------------------------------------------------------------

HELP = [
    ("help [command]", "this list, or one command's usage"),
    ("whoami", "who you are here, and your role in the project"),
    ("project", "the project: name, region, state, API URL"),
    ("branch list | create <name> [--from b] | use <name> | delete <name> --yes", "database branches"),
    ("sql <statement> [--json|--csv]", "run SQL on the current branch (sql alone: multi-line mode, end with ;)"),
    ("sql import s3://bucket/key.csv into <table>", "load a CSV or Parquet file from a linked S3 bucket"),
    ("\\x", "expanded display for sql results, on or off"),
    ("tables / describe <table>", "the tables in public, or one table's columns"),
    ("rest get|post|patch|delete /path [json] [--anon]", "the project's REST API (/rest/v1)"),
    ("auth users", "the app's end users"),
    ("storage ls [bucket[/prefix] | s3://bucket/prefix]", "buckets and files (a linked S3 bucket too)"),
    ("storage put <bucket/path | s3://...> / storage get <...>", "upload (pick a file) or download a small file"),
    ("logs [--tail] [--status 2xx|4xx|5xx] [--source rest] [--limit n]", "the project's logs"),
    ("ops [--failed] [--limit n]", "operations, newest first"),
    ("analytics sql <duckdb sql> [--session id]", "DuckDB on an analytics session"),
    ("teradata sql <sql> [--write]", "Teradata SQL on the attached Elastic Compute system"),
    ("teradata env list | start <name> | stop <name> | use <name> [--user u] [--query-service]",
     "the Teradata cloud account's environments"),
    ("tdmcp tools [--refresh] | call <tool> '<json args>' [--write] | prompts | prompt <name> [json] | test",
     "the Teradata Enterprise MCP server's tools and prompts"),
    ("dashboards [list] / dashboards refresh <id>", "dashboards"),
    ("dbt run|build|test [--select ...] [--job name] [--wait] / dbt jobs / dbt runs / dbt logs <run>",
     "Transformations: run dbt, list jobs and runs, a run's log"),
    ("ai <question> [--new]", "ask the assistant (it only reads; changes come back as SQL to review)"),
    ("keys [--reveal]", "the anon key; --reveal also shows the service_role key (audited)"),
    ("aws <service> <operation> [--param value] [--region r] [--output table]", "AWS, as your project's role"),
    ("aws status | verify | resources | link <arn> | unlink <arn> | console [page]", "the AWS connection"),
    ("functions list | deploy <name> [--template t] [--runtime node|python]", "functions (AWS Lambda in your account)"),
    ("functions invoke <name> '<json>' | logs <name> [--tail] | delete <name> --yes", "test, logs, delete a function"),
    ("script ls | new <name> | edit <name> | show <name> | rm <name>", "saved scripts"),
    ("run <script> [NAME=value ...] / run --file", "run a saved script, or one from a file"),
    ("var ls | set <NAME> <value> | rm <NAME>", "the project's script variables (not secrets)"),
    ("env", "this terminal's settings and the script variables"),
    ("echo <text> / sleep <s>", "for scripts"),
    ("history [n] / clear", "your recent commands here / clear the screen"),
]
COMMANDS = ["help", "whoami", "project", "branch", "sql", "\\x", "tables", "describe", "rest", "auth", "storage",
            "logs", "ops", "analytics", "teradata", "tdmcp", "dashboards", "dbt", "ai", "keys", "aws", "functions", "script", "run", "var",
            "env", "echo", "sleep", "history", "clear", "exit"]
SUBCOMMANDS = {"branch": ["list", "create", "use", "delete"], "rest": ["get", "post", "patch", "delete"],
               "auth": ["users"], "storage": ["ls", "put", "get"], "analytics": ["sql", "sessions"],
               "teradata": ["sql", "env"], "tdmcp": ["tools", "call", "prompts", "prompt", "test"], "dashboards": ["list", "refresh"], "dbt": ["run", "build", "test", "seed", "snapshot", "jobs", "runs", "logs"], "script": ["ls", "new", "edit", "show", "rm"],
               "var": ["ls", "set", "rm"], "sql": ["import"],
               "functions": ["list", "deploy", "invoke", "logs", "delete"],
               "aws": ["status", "verify", "resources", "link", "unlink", "console", "sts", "s3", "ec2", "rds",
                       "lambda", "cloudwatch", "logs", "secretsmanager", "dynamodb", "iam"]}
# Commands whose effect is a change: each gets a terminal.command audit event (besides whatever the
# API route it calls records).
# (sql, keys --reveal, teradata --write and AWS operations are decided in Session._mutating.)
MUTATING = {("branch", "create"), ("branch", "delete"), ("rest", "post"), ("rest", "patch"), ("rest", "delete"),
            ("storage", "put"), ("dashboards", "refresh"), ("dbt", "run"), ("dbt", "build"), ("dbt", "test"),
            ("dbt", "seed"), ("dbt", "snapshot"), ("script", "rm"), ("var", "set"), ("var", "rm"),
            ("analytics", "sql")}
VAR_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
SCRIPT_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


def _log_level(status: str | None) -> str | None:
    return {"2xx": "info", "3xx": "info", "4xx": "warn", "5xx": "error", "error": "error", "warn": "warn",
            "info": "info"}.get((status or "").lower()) if status else None


class Session:
    """One person's terminal on one project (a WebSocket, or a POST per command)."""

    def __init__(self, app, *, project_id: str, token: str, principal_id: str, tenant_id: str, client_ip: str | None,
                 base_url: str, state: dict | None = None):
        import httpx

        self.app, self.pid, self.token = app, project_id, token
        self.principal_id, self.tenant_id = principal_id, tenant_id
        self.client_ip = client_ip or "127.0.0.1"
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(self.client_ip, 0)),
                                      base_url=base_url, timeout=None)
        st = state or {}
        self.branch: str | None = st.get("branch") if isinstance(st.get("branch"), str) else None
        self.expanded: bool = bool(st.get("expanded"))
        self.ai_messages: list = []
        self.keys: dict | None = None
        self.table_names: tuple[float, list[str]] = (0.0, [])
        self.project: dict | None = None
        self.depth = 0
        self.lines_run = 0

    async def close(self):
        await self.http.aclose()

    def state(self) -> dict:
        return {"branch": self.branch, "expanded": self.expanded}

    def prompt(self) -> str:
        name = (self.project or {}).get("name") or self.pid
        return f"{name}{'@' + self.branch if self.branch else ''}$ "

    # ---- the API, in-process, as this person ------------------------------------------------------------

    async def api(self, method: str, path: str, *, body=None, params=None, key: str | None = None,
                  raw: bool = False):
        self._confine(path)
        headers = {"X-Client": "terminal", "X-Request-ID": uuid.uuid4().hex}
        if key is not None:
            headers["apikey"] = key  # the data plane: the project's key only, never the org token
        else:
            headers["Authorization"] = f"Bearer {self.token}"
        kw: dict = {"headers": headers, "params": params}
        if isinstance(body, (bytes, bytearray)):
            kw["content"] = bytes(body)
        elif body is not None:
            kw["json"] = body
        r = await self.http.request(method, path, **kw)
        if r.status_code >= 400:
            msg, step = f"request failed ({r.status_code})", None
            try:
                e = r.json().get("error") or {}
                msg, step = e.get("message") or msg, e.get("next_step")
            except ValueError:
                pass
            raise CommandError(msg, step, r.status_code)
        if raw:
            return r
        if r.status_code == 204 or not r.content:
            return None
        try:
            return r.json()
        except ValueError:
            return r.text

    def _confine(self, path: str) -> None:
        """Backstop: whatever a command built, the request stays on this terminal's project (its
        /v1, /strata/v1 and data-plane routes), plus the two person-level reads it makes (whoami, an
        operation it started). The path is checked as the router will see it: dot segments
        resolved, percent-encoding decoded."""
        import posixpath
        from urllib.parse import unquote, urlsplit

        parts = urlsplit(path)
        p = parts.path
        for _ in range(3):  # %252e%252e... decodes a layer at a time
            p, prev = unquote(p), p
            if p == prev:
                break

        def norm_(s: str) -> str:  # one leading slash (normpath keeps "//", as POSIX allows)
            return "/" + posixpath.normpath("/" + s.replace("\\", "/")).lstrip("/")

        norm = norm_(p) if p else ""
        roots = [f"/v1/projects/{self.pid}", f"/strata/v1/projects/{self.pid}", f"/p/{self.pid}"]
        if self.keys and self.keys.get("path"):
            roots.append(norm_(unquote(self.keys["path"])))
        ok = (not parts.scheme and not parts.netloc and p.startswith("/")
              and ".." not in p.split("/") and "." not in p.split("/")
              and (norm == "/v1/whoami"
                   or (norm.startswith("/v1/operations/") and norm.count("/") == 3)
                   or any(norm == r or norm.startswith(r + "/") for r in roots)))
        if not ok:
            raise CommandError("that target is outside this terminal's project",
                               "A terminal acts on the project it was opened on only.", 400)

    async def project_info(self) -> dict:
        if self.project is None:
            self.project = await self.api("GET", f"/v1/projects/{self.pid}")
        return self.project

    async def service_keys(self, force: bool = False) -> dict:
        """The project's keys, through the audited, editor-only route the dashboard uses."""
        if self.keys is None or force:
            a = await self.api("GET", f"/strata/v1/projects/{self.pid}/api")
            from urllib.parse import urlsplit

            self.keys = {"anon": a["anon_key"], "service_role": a["service_role_key"], "url": a["url"],
                         "path": urlsplit(a["url"]).path.rstrip("/") or f"/p/{self.pid}"}
        return self.keys

    async def data(self, method: str, path: str, *, body=None, params=None, anon: bool = False, raw: bool = False):
        """A call to the project's data plane (/p/<id>/...) with its key; a rotated key is fetched
        again once."""
        for attempt in (0, 1):
            k = await self.service_keys(force=attempt == 1)
            try:
                return await self.api(method, k["path"] + path, body=body, params=params,
                                      key=k["anon"] if anon else k["service_role"], raw=raw)
            except CommandError as exc:
                if exc.status != 401 or attempt == 1:
                    raise

    def allow(self) -> tuple[str, ...]:
        return (self.keys or {}).get("anon"), self.pid

    # ---- running a line ---------------------------------------------------------------------------------

    async def run_line(self, line: str, out: Output, *, file: dict | None = None, variables: dict | None = None,
                       in_script: bool = False) -> bool:
        line = line.strip()
        if not line or line.startswith("#"):
            return True
        if len(line) > MAX_LINE:
            await out(f"error: the line is too long ({len(line)} characters)", "err")
            return False
        if variables is not None:
            try:
                line = substitute(line, variables)
            except CommandError as exc:
                await out(f"error: {exc.message}", "err")
                return False
        name, rest = T.first(line)
        fn = getattr(self, "cmd_" + ("expanded" if name == "\\x" else name)) if name in COMMANDS else None
        if fn is None:
            await out(f"{name[:40]}: command not found. Type help.", "err")
            return False
        if in_script and name in ("clear", "exit"):
            return True
        sub = T.first(rest)[0] or None
        audited = self._mutating(name, sub, rest)
        try:
            limit = DEADLINES.get(name, DEADLINES["default"])
            await self._iam_gate(name)
            await asyncio.wait_for(fn(rest, out, file=file), timeout=limit)
            ok, reason = True, None
        except asyncio.TimeoutError:
            ok, reason = False, "timed out"
            await out(f"error: the command took longer than {int(DEADLINES.get(name, 60))} s and was stopped", "err")
        except CommandError as exc:
            ok, reason = False, exc.message
            await out(f"error: {exc.message}", "err")
            if exc.next_step:
                await out(exc.next_step, "dim")
        except errors.ControlPlaneError as exc:
            ok, reason = False, exc.message
            await out(f"error: {exc.message}", "err")
            if exc.next_step:
                await out(exc.next_step, "dim")
        if audited:
            await self.audit(name, sub, rest, ok, reason)
        return ok

    async def _iam_gate(self, name: str) -> None:
        """Commands that reach data without an API route of their own (sql runs on the project's
        key): the organization's IAM policies decide them too (strata:ExecuteSql). Other commands
        call API routes, which check for themselves."""
        if name != "sql":
            return
        from dataclasses import replace

        from fastapi.concurrency import run_in_threadpool

        def go():
            from ...authz import authenticate
            from ...iam.enforce import check

            p = self.app.state.platform
            with p.sessions() as db:
                ctx = authenticate(db, p.signer, self.token, admin_token=p.settings.admin_token, client="terminal",
                                   request_id=uuid.uuid4().hex, correlation_id=None)
                check(db, replace(ctx, source_ip=self.client_ip), "terminal.sql", tenant_id=self.tenant_id,
                      project_id=self.pid)

        await run_in_threadpool(go)

    def _mutating(self, name: str, sub: str | None, rest: str) -> bool:
        words = rest.split()
        if name == "keys":
            return "--reveal" in words
        if name == "tdmcp":
            return sub == "call" and "--write" in words
        if name == "teradata":
            return "--write" in words or (sub == "env" and len(words) > 1 and words[1] in ("start", "stop", "use"))
        if name == "sql":
            return True  # any statement may change something: each one is audited (its SHA-256 and an excerpt)
        if name == "aws":
            return sub not in (None, "status", "resources", "verify")
        if name == "functions":
            return sub in ("deploy", "invoke", "delete")
        return (name, sub) in MUTATING

    async def audit(self, name: str, sub: str | None, rest: str, ok: bool, reason: str | None) -> None:
        from fastapi.concurrency import run_in_threadpool

        def write():
            import hashlib

            from ...authz import Ctx, audit

            ctx = Ctx(principal_id=self.principal_id, kind="user", tenant_id=self.tenant_id, client="terminal",
                      request_id=uuid.uuid4().hex)
            with self.app.state.platform.sessions() as db:
                audit(db, ctx, "terminal.command", tenant_id=self.tenant_id, project_id=self.pid,
                      result="ok" if ok else "error", command=name, subcommand=(sub or "")[:40],
                      line_sha256=hashlib.sha256(rest.encode()).hexdigest(),
                      line_excerpt=T.redact(f"{name} {rest}")[:200], **({"reason": reason[:300]} if reason else {}))
                db.commit()

        try:
            await run_in_threadpool(write)
        except Exception:  # noqa: BLE001 - the command ran; its API routes audited themselves
            import logging

            logging.getLogger("control_plane.strata.terminal").warning("terminal audit failed", exc_info=True)

    # ---- commands -----------------------------------------------------------------------------------------

    async def cmd_help(self, rest, out, **_):
        w = T.split(rest)
        if w:
            want = w[0].lstrip("\\")
            # An entry can cover several commands ("tables / describe <table>", "echo <text> / sleep <s>").
            hits = [h for h in HELP if want in {p.split()[0].lstrip("\\") for p in h[0].split(" / ") if p.strip()}
                    or h[0].startswith(w[0])]
            if not hits:
                raise CommandError(f"no command {w[0]!r}")
            for u, d in hits:
                await out(f"  {u}\n      {d}")
            return
        await out("Strata terminal: commands run on the server as you, through the project's API. "
                  "Not a shell: no pipes, files or programs.", "dim")
        width = max(len(u) for u, _ in HELP)
        await out("\n".join(f"  {u.ljust(min(width, 58))}  {d}" if len(u) <= 58 else f"  {u}\n  {' ' * 58}  {d}"
                            for u, d in HELP))
        await out("Keys: ↑/↓ history, Tab completes, Ctrl+C stops a command, Ctrl+L clears. A line that starts with a "
                  "space isn't saved in your history.", "dim")

    async def cmd_exit(self, rest, out, **_):
        await out.event({"type": "close"})

    async def cmd_clear(self, rest, out, **_):
        await out.event({"type": "clear"})

    async def cmd_echo(self, rest, out, **_):
        await out(rest)

    async def cmd_sleep(self, rest, out, **_):
        try:
            s = float(rest.strip() or "1")
        except ValueError:
            raise CommandError("sleep takes seconds, e.g. sleep 2") from None
        await asyncio.sleep(max(0.0, min(s, 30.0)))

    async def cmd_whoami(self, rest, out, **_):
        from fastapi.concurrency import run_in_threadpool

        who = await self.api("GET", "/v1/whoami")

        def facts():
            from sqlalchemy import select

            from ...authz import Ctx, effective_level
            from ...models import Project, StrataAccount, StrataMembership

            with self.app.state.platform.sessions() as db:
                m = db.scalars(select(StrataMembership).where(StrataMembership.principal_id == self.principal_id)).first()
                acc = db.get(StrataAccount, m.account_id) if m else None
                proj = db.get(Project, self.pid)
                ctx = Ctx(principal_id=self.principal_id, kind="user", tenant_id=self.tenant_id, client="terminal")
                level, _ = effective_level(db, ctx, proj.tenant_id, proj.workspace_id, proj.id)
                return {"email": acc.email if acc else None, "org_role": m.role if m else None,
                        "level": {0: "none", 1: "viewer", 2: "editor", 3: "owner"}.get(level, str(level))}

        f = await run_in_threadpool(facts)
        rows = [["email", f["email"]], ["principal", who.get("principal_id")], ["organization", who.get("tenant_id")],
                ["organization role", f["org_role"]], ["project access", f["level"]], ["client", who.get("client")]]
        await out(T.table(["", ""], rows).split("\n", 2)[2])

    async def cmd_project(self, rest, out, **_):
        self.project = None  # fresh: the state may have changed
        p = await self.project_info()
        rows = [["name", p.get("name")], ["id", p.get("id")], ["region", p.get("region")], ["state", p.get("state")],
                ["plan", p.get("plan")], ["created", p.get("created_at")],
                ["REST API", f"/p/{self.pid}/rest/v1"], ["branch", self.branch or "main"]]
        await out(T.table(["", ""], rows).split("\n", 2)[2])

    async def cmd_env(self, rest, out, **_):
        await out(f"PROJECT_ID={self.pid}\nBRANCH={self.branch or 'main'}\nEXPANDED={'on' if self.expanded else 'off'}")
        v = await self.api("GET", f"/strata/v1/projects/{self.pid}/terminal/variables")
        if v["items"]:
            await out("# script variables (var ls)", "dim")
            await out("\n".join(f"{i['name']}={i['value']}" for i in v["items"]))

    async def cmd_expanded(self, rest, out, **_):
        self.expanded = not self.expanded
        await out(f"Expanded display is {'on' if self.expanded else 'off'}.", "dim")

    # -- branches
    async def _resources(self) -> list[dict]:
        d = await self.api("GET", f"/v1/projects/{self.pid}/resources")
        return [r for r in (d or {}).get("items", []) if not r.get("deleted_at") and r.get("state") != "deleted"]

    async def _branches(self) -> tuple[dict | None, list[dict]]:
        items = [r for r in await self._resources() if r.get("service") == "mercury"]
        dbr = next((r for r in items if r["kind"] == "database" and r["name"] == "main"), None) or \
            next((r for r in items if r["kind"] == "database"), None)
        return dbr, [r for r in items if r["kind"] == "branch" and (dbr is None or r.get("parent_id") == dbr["id"])]

    async def _wait(self, out, op_id: str, what: str, limit: float = 150.0) -> dict:
        t0 = time.monotonic()
        last = None
        while True:
            op = await self.api("GET", f"/v1/operations/{op_id}")
            if op.get("state") != last:
                last = op.get("state")
                await out(f"  {what}: {last}", "dim")
            if op.get("state") in ("succeeded", "failed", "cancelled"):
                return op
            if time.monotonic() - t0 > limit:
                raise CommandError(f"{what} is still running (operation {op_id})", "See it with: ops")
            await asyncio.sleep(1.5)

    async def cmd_branch(self, rest, out, **_):
        f, w = T.flags(T.split(rest), {"from": True, "ttl-hours": True, "no-wait": False, "yes": False})
        sub = w[0] if w else "list"
        if sub == "list":
            _, brs = await self._branches()
            rows = [[("* " if (b["name"] == (self.branch or "main")) else "  ") + b["name"], b.get("state"),
                     (b.get("spec") or {}).get("expires_at") or (b.get("observed") or {}).get("expires_at") or "",
                     b.get("created_at", "")[:19]] for b in brs]
            await out(T.table(["branch", "state", "expires", "created"], rows))
            return
        if len(w) < 2:
            raise CommandError(f"usage: branch {sub} <name>")
        name = w[1]
        dbr, brs = await self._branches()
        by = {b["name"]: b for b in brs}
        if sub == "use":
            if name != "main" and name not in by:
                raise CommandError(f"no branch {name!r}", "See them with: branch list")
            self.branch = None if name == "main" else name
            self.table_names = (0.0, [])
            await out(f"Using branch {name}.", "ok")
            return
        if sub == "create":
            if not re.match(r"^[a-z0-9][a-z0-9-]{0,59}$", name):
                raise CommandError("branch names are lowercase letters, digits and hyphens")
            if dbr is None:
                raise CommandError("the project's database isn't ready yet")
            src = by.get(f.get("from") or "main")
            if src is None:
                raise CommandError(f"no branch {f.get('from')!r} to copy")
            spec = {"from_branch": src["id"]}
            if f.get("ttl-hours"):
                try:
                    spec["ttl_s"] = int(float(f["ttl-hours"]) * 3600)
                except ValueError:
                    raise CommandError("--ttl-hours takes a number") from None
            r = await self.api("POST", f"/v1/projects/{self.pid}/resources",
                               body={"service": "mercury", "kind": "branch", "name": name, "parent_id": dbr["id"],
                                     "spec": spec})
            op = r.get("operation") or {}
            await out(f"Creating branch {name} from {src['name']} (operation {op.get('id')}).")
            if f.get("no-wait"):
                return
            op = await self._wait(out, op["id"], "branch")
            if op.get("state") != "succeeded":
                raise CommandError(f"creating the branch {op.get('state')}", "See: ops --failed")
            rid = op.get("resource_id") or (r.get("resource") or {}).get("id")
            e = await self.api("POST", f"/v1/projects/{self.pid}/resources",
                               body={"service": "mercury", "kind": "endpoint", "name": name[:60].rstrip("-") + "-rw",
                                     "parent_id": rid, "spec": {"mode": "read_write", "min_cu": 0, "max_cu": 1,
                                                                "suspend_when_idle": True}})
            op = await self._wait(out, e["operation"]["id"], "endpoint")
            if op.get("state") != "succeeded":
                raise CommandError(f"starting the branch's endpoint {op.get('state')}")
            await out(f"Branch {name} is ready. Use it with: branch use {name}", "ok")
            return
        if sub == "delete":
            if name == "main":
                raise CommandError("main can't be deleted")
            if name not in by:
                raise CommandError(f"no branch {name!r}")
            if not f.get("yes"):
                raise CommandError(f"this deletes branch {name} and its data", f"Run: branch delete {name} --yes")
            r = await self.api("DELETE", f"/v1/projects/{self.pid}/resources/{by[name]['id']}")
            if self.branch == name:
                self.branch = None
            await out(f"Deleting branch {name} (operation {((r or {}).get('operation') or {}).get('id')}).", "ok")
            return
        raise CommandError(f"unknown subcommand {sub!r}", "branch list | create | use | delete")

    # -- SQL
    async def cmd_sql(self, rest, out, **_):
        body = rest.strip()
        fmt = None
        for flag in ("--json", "--csv"):
            if body.startswith(flag + " ") or body == flag:
                fmt, body = flag[2:], body[len(flag):].strip()
            elif body.endswith(" " + flag):
                fmt, body = flag[2:], body[:-len(flag)].strip()
        if body in ("\\x", "\\x on", "\\x off"):
            self.expanded = body != "\\x off" if body != "\\x" else not self.expanded
            await out(f"Expanded display is {'on' if self.expanded else 'off'}.", "dim")
            return
        m = re.match(r"(?is)^import\s+(s3://\S+)\s+into\s+([A-Za-z_][A-Za-z0-9_]{0,62})(?:\s+--format\s+(csv|parquet))?\s*;?$",
                     body)
        if m:
            r = await self.api("POST", f"/strata/v1/projects/{self.pid}/aws/import",
                               body={"uri": m.group(1), "table": m.group(2), "format": m.group(3) or "auto",
                                     "branch": self.branch})
            await out(f"Imported {r['rows']} row(s) from {r['source']} into {'new table ' if r['created'] else ''}"
                      f"public.{r['table']} ({r['bytes']} bytes, {r['format']}).", "ok")
            self.table_names = (0.0, [])
            return
        if not body:
            raise CommandError("usage: sql <statement>", "Or type sql alone for multi-line mode.")
        qs = {"branch": self.branch} if self.branch else None
        r = await self.data("POST", "/pg/v1/query", body={"query": body}, params=qs)
        await self.show_result(r, out, fmt)
        if re.match(r"(?is)^\s*(create|drop|alter)\b", body):
            self.table_names = (0.0, [])

    async def show_result(self, r: dict, out, fmt: str | None = None):
        cols, rows = r.get("columns"), r.get("rows")
        if cols is None:
            await out(str(r.get("command") or "OK") + (f" ({r['elapsed_ms']} ms)" if r.get("elapsed_ms") else ""), "ok")
            return
        if fmt == "json":
            await out(T.as_json(cols, rows))
        elif fmt == "csv":
            await out(T.as_csv(cols, rows))
        elif self.expanded:
            await out(T.expanded(cols, rows) if rows else "(0 rows)")
        else:
            numeric = [t in T.NUMERIC_TYPES for t in (r.get("types") or [None] * len(cols))]
            await out(T.table(cols, rows, numeric=numeric))
        if fmt is None:
            note = f"({len(rows)} row{'s' if len(rows) != 1 else ''}"
            note += (", truncated" if r.get("truncated") else "") + (f", {r['elapsed_ms']} ms" if r.get("elapsed_ms") else "")
            await out(note + ")", "dim")

    async def _tables(self) -> list[dict]:
        qs = {"branch": self.branch} if self.branch else None
        t = (await self.data("GET", "/pg/v1/tables", params=qs))["tables"]
        self.table_names = (time.monotonic(), [x["name"] for x in t])
        return t

    async def cmd_tables(self, rest, out, **_):
        t = await self._tables()
        if not t:
            await out("No tables in public yet. Create one: sql create table ...", "dim")
            return
        await out(T.table(["table", "rows (est.)", "rls", "policies", "columns"],
                          [[x["name"], x["rows_estimate"], "on" if x["rls_enabled"] else "OFF", x["policies"],
                            len(x["columns"])] for x in t], numeric=[False, True, False, True, True]))

    async def cmd_describe(self, rest, out, **_):
        name = rest.strip().strip('"')
        if not name:
            raise CommandError("usage: describe <table>")
        t = next((x for x in await self._tables() if x["name"] == name), None)
        if t is None:
            raise CommandError(f"no table public.{name}", "See them with: tables")
        await out(f"public.{name}  (row-level security {'on' if t['rls_enabled'] else 'OFF'}, "
                  f"{t['policies']} polic{'y' if t['policies'] == 1 else 'ies'})", "head")
        await out(T.table(["column", "type", "nullable", "default", "key"],
                          [[c["name"], c["type"], "yes" if c["nullable"] else "no", c.get("default") or "",
                            "PK" if c.get("primary_key") else ""] for c in t["columns"]]))

    # -- REST, auth, storage
    async def cmd_rest(self, rest, out, **_):
        method, after = T.first(rest)
        method = method.lower()
        if method not in ("get", "post", "patch", "delete"):
            raise CommandError("usage: rest get|post|patch|delete /path [json]")
        path, payload = T.first(after)
        anon = False
        for part in (" --anon", "--anon"):
            if payload.endswith(part):
                anon, payload = True, payload[:-len(part)].strip()
        if path == "--anon":
            anon, (path, payload) = True, T.first(payload)
        if not _rest_path_ok(path):
            raise CommandError("the path must be under the REST API, e.g. /todos?select=*")
        body = None
        if payload:
            try:
                body = json.loads(payload)
            except ValueError:
                raise CommandError("the body isn't valid JSON") from None
        if method != "get" and body is None and method != "delete":
            raise CommandError(f"rest {method} needs a JSON body")
        p, _, q = path[1:].partition("?")
        from urllib.parse import parse_qsl

        params = parse_qsl(q, keep_blank_values=True) if q else None
        r = await self.data(method.upper(), "/rest/v1/" + p, body=body, params=params, anon=anon, raw=True)
        txt = r.text
        try:
            txt = json.dumps(r.json(), indent=2, ensure_ascii=False)
        except ValueError:
            pass
        await out(f"HTTP {r.status_code}" + (f"  Content-Range: {r.headers['content-range']}"
                                             if r.headers.get("content-range") else ""), "dim")
        if txt:
            await out(txt)

    async def cmd_auth(self, rest, out, **_):
        w = T.split(rest)
        if not w or w[0] != "users":
            raise CommandError("usage: auth users")
        r = await self.data("GET", "/auth/v1/admin/users", params={"per_page": 200})
        await out(T.table(["id", "email", "confirmed", "mfa", "created", "last sign-in"],
                          [[u["id"], u["email"], "yes" if u.get("email_confirmed_at") else "no",
                            "on" if u.get("mfa_enabled") else "", (u.get("created_at") or "")[:19],
                            (u.get("last_sign_in_at") or "")[:19]] for u in r["users"]]))
        await out(f"({r['total']} user{'s' if r['total'] != 1 else ''})", "dim")

    async def cmd_storage(self, rest, out, *, file=None, **_):
        w = T.split(rest)
        sub = w[0] if w else "ls"
        target = w[1] if len(w) > 1 else ""
        if target.startswith("s3://"):
            return await self._s3_storage(sub, target, out, file)
        if sub == "ls":
            if not target:
                b = await self.data("GET", "/storage/v1/bucket")
                await out(T.table(["bucket", "public", "files", "size"],
                                  [[x["name"], "yes" if x["public"] else "no", x["objects"], x["size"]] for x in b],
                                  numeric=[False, False, True, True]) if b else "No buckets yet.")
                return
            bucket, _, prefix = target.partition("/")
            objs = await self.data("POST", f"/storage/v1/object/list/{_seg(bucket)}",
                                   body={"prefix": prefix, "limit": 1000, "recursive": True})
            await out(T.table(["name", "size", "type", "updated"],
                              [[o["name"], o["size"], o.get("content_type") or "", (o.get("updated_at") or "")[:19]]
                               for o in objs], numeric=[False, True, False, False]) if objs else "No files.")
            return
        bucket, _, path = target.partition("/")
        if sub == "put":
            if not file:
                raise CommandError("pick a file to upload", "In the browser, storage put opens a file picker.")
            data = _file_bytes(file)
            dest = path if path and not path.endswith("/") else path + str(file.get("name") or "file")
            ctype = str(file.get("type") or "application/octet-stream")[:200]
            r = await self._put_object(bucket, dest, data, ctype)
            await out(f"Uploaded {r['Key']} ({r['size']} bytes).", "ok")
            return
        if sub == "get":
            if not path:
                raise CommandError("usage: storage get <bucket>/<path>")
            objs = await self.data("POST", f"/storage/v1/object/list/{_seg(bucket)}", body={"prefix": path, "limit": 2, "recursive": True})
            meta = next((o for o in objs or [] if o["name"] == path), None)
            if meta is None:
                raise CommandError(f"no file {bucket}/{path}")
            if int(meta.get("size") or 0) > MAX_FILE:
                raise CommandError(f"the file is {meta['size']} bytes; the terminal downloads up to "
                                   f"{MAX_FILE // 1024 ** 2} MB", "Use the Storage page or the API for larger files.")
            r = await self.data("GET", f"/storage/v1/object/{_seg(bucket)}/{_enc_path(path)}", raw=True)
            await out.event({"type": "download", "name": path.rsplit("/", 1)[-1],
                             "content_type": r.headers.get("content-type") or "application/octet-stream",
                             "b64": base64.b64encode(r.content).decode()})
            await out(f"Downloading {bucket}/{path} ({len(r.content)} bytes).", "ok")
            return
        raise CommandError("usage: storage ls|put|get ...")

    async def _put_object(self, bucket: str, dest: str, data: bytes, ctype: str) -> dict:
        for attempt in (0, 1):
            k = await self.service_keys(force=attempt == 1)
            url = k["path"] + f"/storage/v1/object/{_seg(bucket)}/{_enc_path(dest)}"
            self._confine(url)
            r = await self.http.request("PUT", url,
                                        content=data, headers={"apikey": k["service_role"], "Content-Type": ctype,
                                                               "X-Client": "terminal"})
            if r.status_code == 401 and attempt == 0:
                continue
            if r.status_code >= 400:
                e = (r.json().get("error") or {}) if r.headers.get("content-type", "").startswith("application/json") else {}
                raise CommandError(e.get("message") or f"upload failed ({r.status_code})", e.get("next_step"),
                                   r.status_code)
            return r.json()

    async def _s3_storage(self, sub, target, out, file):
        if sub == "ls":
            r = await self.api("POST", f"/strata/v1/projects/{self.pid}/aws/storage", body={"action": "ls", "uri": target})
            res = r["result"]
            rows = [[p, "", ""] for p in res.get("CommonPrefixes", [])] + \
                [[o["Key"], o.get("Size"), (o.get("LastModified") or "")[:19]] for o in res.get("Contents", [])]
            await out(T.table(["key", "size", "modified"], rows, numeric=[False, True, False]) if rows else "No objects.")
            if r.get("truncated"):
                await out("(more objects not shown)", "dim")
            return
        if sub == "get":
            r = await self.api("POST", f"/strata/v1/projects/{self.pid}/aws/storage", body={"action": "get", "uri": target})
            await out.event({"type": "download", "name": r["name"], "content_type": r.get("content_type") or
                             "application/octet-stream", "b64": r["body_b64"]})
            await out(f"Downloading {target} ({r['size']} bytes).", "ok")
            return
        if sub == "put":
            if not file:
                raise CommandError("pick a file to upload")
            data = _file_bytes(file)
            uri = target if not target.endswith("/") else target + str(file.get("name") or "file")
            r = await self.api("POST", f"/strata/v1/projects/{self.pid}/aws/storage",
                               body={"action": "put", "uri": uri, "body_b64": base64.b64encode(data).decode(),
                                     "content_type": str(file.get("type") or "")[:200] or None})
            await out(f"Uploaded {r['key']} ({r['size']} bytes).", "ok")
            return
        raise CommandError("usage: storage ls|get|put s3://bucket/path")

    # -- observability
    async def cmd_logs(self, rest, out, **_):
        f, _ = T.flags(T.split(rest), {"tail": False, "status": True, "source": True, "limit": True, "q": True})
        try:
            limit = max(1, min(int(f.get("limit") or 50), 1000))
        except ValueError:
            raise CommandError("--limit takes a number") from None
        params = {"limit": limit}
        lvl = _log_level(f.get("status"))
        if f.get("status") and not lvl:
            raise CommandError("--status is 2xx, 4xx or 5xx")
        if lvl:
            params["level"] = lvl
        if f.get("source"):
            src = str(f["source"])
            params["service"] = src if src.startswith("strata-") or src in ("mercury", "management-api") else "strata-" + src
        if f.get("q"):
            params["q"] = f["q"]
        seen: set = set()

        async def page(first: bool):
            r = await self.api("GET", f"/v1/projects/{self.pid}/logs", params=params)
            items = list(reversed(r.get("items", [])))
            new = [e for e in items if (e["at"], e["message"], e.get("request_id")) not in seen]
            for e in new:
                seen.add((e["at"], e["message"], e.get("request_id")))
            if first and not new:
                await out("No log entries.", "dim")
            for e in new:
                style = {"error": "err", "warn": "warn"}.get(e["level"])
                await out(f"{e['at'][:19].replace('T', ' ')}  {e['level']:<5}  {e['service']:<16}  {e['message']}", style)

        await page(True)
        if f.get("tail"):
            await out("Following new entries (Ctrl+C to stop).", "dim")
            params["limit"] = 200
            t0 = time.monotonic()
            while time.monotonic() - t0 < DEADLINES["logs"] - 5:
                await asyncio.sleep(TAIL_EVERY_S)
                await page(False)

    async def cmd_ops(self, rest, out, **_):
        f, _ = T.flags(T.split(rest), {"failed": False, "limit": True})
        n = str(f.get("limit") or "20")
        params = {"limit": max(1, min(int(n) if n.isdigit() else 20, 100))}
        if f.get("failed"):
            params["state"] = "failed"
        r = await self.api("GET", f"/v1/projects/{self.pid}/operations", params=params)
        items = r.get("items", r if isinstance(r, list) else [])
        await out(T.table(["id", "type", "state", "step", "updated"],
                          [[o["id"], o["type"], o["state"], o.get("pending_step") or "", (o.get("updated_at") or "")[:19]]
                           for o in items]) if items else "No operations.")

    # -- analytics, teradata, dashboards
    async def cmd_analytics(self, rest, out, **_):
        sub, body = T.first(rest)
        sessions = [r for r in await self._resources() if r.get("service") == "analytics" and r.get("kind") == "session"]
        if sub == "sessions":
            await out(T.table(["session", "name", "state", "created"],
                              [[s["id"], s["name"], s["state"], s.get("created_at", "")[:19]] for s in sessions])
                      if sessions else "No analytics sessions. Start one on the Analytics page.")
            return
        if sub != "sql":
            raise CommandError("usage: analytics sql <duckdb sql> [--session id] | analytics sessions")
        sid = None
        m = re.search(r"\s--session\s+(\S+)\s*$", " " + body)
        if m:
            sid, body = m.group(1), (" " + body)[:m.start()].strip()
        live = [s for s in sessions if s.get("state") in ("ready", "parked", "running", "suspended")] or sessions
        if sid is None:
            if not live:
                raise CommandError("no analytics session", "Start one on the Analytics page.")
            sid = sorted(live, key=lambda s: s.get("created_at", ""))[-1]["id"]
        if not body:
            raise CommandError("usage: analytics sql <duckdb sql>")
        r = await self.api("POST", f"/strata/v1/projects/{self.pid}/analytics/{sid}/query", body={"query": body})
        await self.show_result(r, out)

    async def cmd_teradata(self, rest, out, **_):
        sub, body = T.first(rest)
        if sub == "env":
            return await self.teradata_env(body, out)
        if sub != "sql":
            raise CommandError("usage: teradata sql <sql> [--write] | teradata env list|start|stop|use <name>")
        write = False
        if body.endswith(" --write") or body.startswith("--write "):
            write, body = True, body.replace("--write", "", 1).strip()
        r = await self.api("POST", f"/strata/v1/projects/{self.pid}/ec/teradata/query",
                           body={"query": body, "mode": "statement" if write else "query"})
        await self.show_result(r, out)

    async def teradata_env(self, rest, out):
        """The project's Teradata cloud account (strata/teradata/cloud_routes.py): the same routes,
        and so the same permission checks, as the Engines page."""
        w = T.split(rest)
        base = f"/strata/v1/projects/{self.pid}/ec/teradata/cloud/environments"
        sub = w[0] if w else "list"
        if sub == "list":
            r = await self.api("GET", base)
            items = r.get("items") or []
            att = r.get("attached_environment")
            await out(T.table(["name", "state", "region", "host", ""],
                              [[e["name"], e["state"], e.get("region") or "", e.get("host") or "(none)",
                                "attached" if e["name"] == att else ""] for e in items])
                      if items else "No environments in the Teradata cloud account yet. Create one on the Engines page.")
            return
        if sub in ("start", "stop"):
            if len(w) < 2:
                raise CommandError(f"usage: teradata env {sub} <name>")
            r = await self.api("POST", f"{base}/{_seg(w[1])}:{sub}")
            op = r.get("operation") or {}
            verb = "Starting" if sub == "start" else "Stopping"
            await out(f"{verb} {w[1]}: operation {op.get('id')} ({op.get('state')})"
                      + (" — already in progress." if r.get("replayed") else "."), "ok")
            await out("Follow it with `ops`, or on the Operations page.", "dim")
            return
        if sub == "use":
            f, a = T.flags(w[1:], {"user": True, "database": True, "query-service": False})
            if not a:
                raise CommandError("usage: teradata env use <name> [--user demo_user] [--database db] [--query-service]")
            body = {"user": f.get("user") or "demo_user", "database": f.get("database"),
                    "method": "query_service" if f.get("query-service") else "native"}
            r = await self.api("POST", f"{base}/{_seg(a[0])}:use", body=body)
            t = r.get("teradata") or {}
            await out(f"Attached {a[0]}: {t.get('user')}@{t.get('host')} ({t.get('method')}). SELECT 1 answered.", "ok")
            return
        raise CommandError("usage: teradata env list | start <name> | stop <name> | use <name>")

    async def cmd_tdmcp(self, rest, out, **_):
        """The project's Teradata Enterprise MCP server (strata/teradata/emcp_routes.py): the same
        routes, and so the same checks, as the Engines page. A tool Enterprise MCP doesn't mark
        read-only runs only with --write."""
        base = f"/strata/v1/projects/{self.pid}/ec/emcp"
        sub, body = T.first(rest)
        usage = ("usage: tdmcp tools [--refresh] | tdmcp call <tool> '<json args>' [--write] | tdmcp prompts | "
                 "tdmcp prompt <name> ['<json args>'] | tdmcp test")
        bad_args = "the arguments must be one JSON object, in quotes: '{\"key\": \"value\"}'"
        if sub in ("", "tools"):
            r = await self.api("GET", base + "/tools", params={"refresh": "true"} if "--refresh" in body.split() else None)
            items = r.get("items") or []
            srv = r.get("server") or {}
            await out(f"{srv.get('name') or 'Enterprise MCP'} {srv.get('version') or ''}".strip()
                      + f": {len(items)} tools, {r.get('read_only_count', 0)} read-only", "dim")
            if items:
                await out(T.table(["tool", "mode", "description"],
                                  [[t["name"], "read" if t["read_only"] else "write (--write)",
                                    (t.get("description") or "")[:90]] for t in items]))
            return
        if sub == "test":
            r = await self.api("POST", base + ":check")
            if not r.get("ok"):
                raise CommandError(r.get("error") or "the test failed")
            s = r.get("summary") or {}
            srv = s.get("server") or {}
            await out(f"Enterprise MCP answered: {srv.get('name') or 'server'} {srv.get('version') or ''}, "
                      f"protocol {s.get('protocol_version')}, {s.get('tool_count')} tools "
                      f"({s.get('read_only_count')} read-only).", "ok")
            return
        if sub == "prompts":
            r = await self.api("GET", base + "/prompts")
            items = r.get("items") or []
            await out(T.table(["prompt", "arguments", "description"],
                              [[p["name"], ", ".join(a["name"] + ("*" if a.get("required") else "")
                                                     for a in p.get("arguments") or []),
                                (p.get("description") or "")[:90]] for p in items])
                      if items else "This Enterprise MCP server offers no prompts.")
            return
        if sub in ("call", "prompt"):
            w = T.split(body)
            write = "--write" in w
            w = [x for x in w if x != "--write"]
            if not w:
                raise CommandError(usage)
            try:
                args = json.loads(w[1]) if len(w) > 1 else {}
            except ValueError:
                raise CommandError(bad_args) from None
            if not isinstance(args, dict) or len(w) > 2:
                raise CommandError(bad_args)
            if sub == "prompt":
                r = await self.api("POST", f"{base}/prompts/{_seg(w[0])}:get", body={"arguments": args})
                for m in r.get("messages") or []:
                    await out(f"[{m.get('role')}]", "dim")
                    await out((m.get("content") or {}).get("text") or "")
                return
            r = await self.api("POST", f"{base}/tools/{_seg(w[0])}:call", body={"arguments": args, "write": write})
            for c in r.get("content") or []:
                await out(c.get("text") or "", "err" if r.get("isError") else None)
            if r.get("truncated"):
                await out("(Enterprise MCP's answer was cut short)", "warn")
            return
        raise CommandError(usage)

    async def cmd_dashboards(self, rest, out, **_):
        w = T.split(rest)
        sub = w[0] if w else "list"
        if sub == "list":
            r = await self.api("GET", f"/strata/v1/projects/{self.pid}/dashboards")
            items = r.get("items", [])
            await out(T.table(["id", "title", "widgets", "refreshed", "status"],
                              [[d["id"], d["title"], len(d.get("widgets") or []) if "widgets" in d else d.get("widget_count", ""),
                                (d.get("last_refreshed_at") or "")[:19], d.get("last_status") or ""] for d in items])
                      if items else "No dashboards.")
            return
        if sub == "refresh" and len(w) > 1:
            d = await self.api("POST", f"/strata/v1/projects/{self.pid}/dashboards/{_seg(w[1])}:refresh")
            await out(f"Refreshed {d.get('title')}: {d.get('last_status') or 'ok'}.", "ok")
            return
        raise CommandError("usage: dashboards [list] | dashboards refresh <id>")

    async def cmd_dbt(self, rest, out, **_):
        """Transformations (strata/dbt): queue a run (a job, or a command with --select), list jobs
        and runs, print a run's log. --wait follows the run until it finishes."""
        w = T.split(rest)
        sub = w[0] if w else "runs"
        base = f"/strata/v1/projects/{self.pid}/dbt"
        usage = "usage: dbt run|build|test|seed|snapshot [--select ...] [--job name] [--wait] | dbt jobs | dbt runs | dbt logs <run>"
        if sub == "jobs":
            r = await self.api("GET", f"{base}/jobs")
            items = r.get("items", [])
            await out(T.table(["name", "commands", "schedule", "next run", "last"],
                              [[j["name"], "; ".join(j["commands"])[:60], j["schedule"], (j.get("next_run_at") or "")[:16],
                                j.get("last_status") or ""] for j in items]) if items else "No dbt jobs.")
            return
        if sub == "runs":
            r = await self.api("GET", f"{base}/runs", params={"limit": 10})
            items = r.get("items", [])
            await out(T.table(["id", "status", "target", "commands", "started"],
                              [[x["id"], x["status"], x["target"], "; ".join(x["commands"])[:50],
                                (x.get("started_at") or x.get("created_at") or "")[:19]] for x in items])
                      if items else "No dbt runs yet.")
            return
        if sub == "logs":
            if len(w) < 2:
                raise CommandError("usage: dbt logs <run id>")
            r = await self.api("GET", f"{base}/runs/{_seg(w[1])}")
            await out(r.get("log") or "(no log yet)")
            await out(f"{r['status']}: {r.get('summary') or ''}", "ok" if r["status"] == "succeeded" else
                      "err" if r["status"] == "failed" else "dim")
            return
        if sub in ("run", "build", "test", "seed", "snapshot"):
            args, job, wait, i = [], None, False, 1
            while i < len(w):
                if w[i] == "--job" and i + 1 < len(w):
                    job, i = w[i + 1], i + 2
                elif w[i] == "--wait":
                    wait, i = True, i + 1
                else:
                    args.append(w[i])
                    i += 1
            import shlex

            body = {"job": job} if job else {"commands": ["dbt " + " ".join(shlex.quote(a) for a in [sub, *args])]}
            r = await self.api("POST", f"{base}/runs", body=body)
            await out(f"Queued dbt run {r['id']} ({'; '.join(r['commands'])[:120]}). `dbt logs {r['id']}` shows its log.",
                      "ok")
            if wait:
                import asyncio

                shown = 0
                while True:
                    await asyncio.sleep(TAIL_EVERY_S)
                    cur = await self.api("GET", f"{base}/runs/{_seg(r['id'])}")
                    lines = (cur.get("log") or "").split("\n") if cur.get("log") else []
                    for line in lines[shown:]:
                        await out(line)
                    shown = len(lines)
                    if cur["status"] in ("succeeded", "failed", "skipped", "cancelled"):
                        await out(f"{cur['status']}: {cur.get('summary') or ''}",
                                  "ok" if cur["status"] == "succeeded" else "err")
                        return
            return
        raise CommandError(usage)

    async def cmd_ai(self, rest, out, **_):
        q = rest.strip()
        if q.startswith("--new"):
            self.ai_messages, q = [], q[5:].strip()
            if not q:
                await out("New conversation.", "dim")
                return
        if not q:
            raise CommandError("usage: ai <question>")
        await out("Thinking…", "dim")
        r = await self.api("POST", f"/strata/v1/projects/{self.pid}/assistant",
                           body={"prompt": q[:8000], "messages": self.ai_messages})
        self.ai_messages = r.get("messages") or []
        if len(json.dumps(self.ai_messages)) > 300_000:
            self.ai_messages = []
        for s in r.get("steps", []):
            await out(f"  · {s['tool']}{'' if s.get('ok') else ' (failed)'}", "dim")
        await out(r.get("reply") or "")
        for p in r.get("proposals", []):
            await out(f"Proposed: {p['title']} (not run; review it, then run it with sql)", "head")
            await out(p["sql"])

    async def cmd_keys(self, rest, out, **_):
        reveal = "--reveal" in T.split(rest)
        k = await self.service_keys(force=reveal)
        await out(f"API URL       {k['path']}")
        await out(f"anon key      {k['anon']}")
        if reveal:
            # Shown as asked, never redacted here, and never kept: history stores the command, not
            # its output (TM-TERM-4). The reveal itself is audited (terminal.command, keys --reveal).
            await out(f"service_role  {k['service_role']}", "warn", raw=True)
            await out("The service_role key bypasses row-level security. Keep it on servers only.", "dim")
        else:
            await out("service_role  (hidden: keys --reveal shows it, audited)", "dim")

    # -- variables and scripts
    async def cmd_var(self, rest, out, **_):
        sub, after = T.first(rest)
        base = f"/strata/v1/projects/{self.pid}/terminal/variables"
        if sub in ("", "ls"):
            v = await self.api("GET", base)
            await out(T.table(["name", "value"], [[i["name"], i["value"]] for i in v["items"]]) if v["items"]
                      else "No script variables. Add one: var set NAME value")
            return
        name, value = T.first(after)
        if sub in ("set", "rm") and name and not VAR_NAME.match(name):
            raise CommandError("variable names are capital letters, digits and _ (NAME, API_URL)")
        if sub == "set" and name:
            await self.api("PUT", f"{base}/{_seg(name)}", body={"value": value})
            await out(f"{name} set.", "ok")
            return
        if sub == "rm" and name:
            await self.api("DELETE", f"{base}/{_seg(name)}")
            await out(f"{name} removed.", "ok")
            return
        raise CommandError("usage: var ls | var set NAME value | var rm NAME")

    async def cmd_script(self, rest, out, **_):
        w = T.split(rest)
        sub = w[0] if w else "ls"
        base = f"/strata/v1/projects/{self.pid}/terminal/scripts"
        if sub == "ls":
            r = await self.api("GET", base)
            await out(T.table(["script", "lines", "bytes", "updated"],
                              [[s["name"], s["lines"], s["bytes"], s["updated_at"][:19]] for s in r["items"]],
                              numeric=[False, True, True, False]) if r["items"] else "No scripts. Make one: script new <name>")
            return
        if len(w) < 2:
            raise CommandError(f"usage: script {sub} <name>")
        name = w[1]
        if not SCRIPT_NAME.match(name):
            raise CommandError("script names are lowercase letters, digits, ., - and _")
        if sub in ("new", "edit"):
            body = ""
            try:
                body = (await self.api("GET", f"{base}/{_seg(name)}"))["body"]
            except CommandError as exc:
                if exc.status != 404:
                    raise
                if sub == "edit":
                    raise CommandError(f"no script {name!r}", f"Make it: script new {name}") from None
            await out.event({"type": "edit", "name": name, "body": body})
            await out(f"Editing {name}: save in the editor.", "dim")
            return
        if sub == "show":
            s = await self.api("GET", f"{base}/{_seg(name)}")
            await out(s["body"])
            return
        if sub == "rm":
            await self.api("DELETE", f"{base}/{_seg(name)}")
            await out(f"Script {name} deleted.", "ok")
            return
        raise CommandError("usage: script ls | new | edit | show | rm <name>")

    async def cmd_run(self, rest, out, *, file=None, **_):
        w = T.split(rest)
        if not w:
            raise CommandError("usage: run <script> [NAME=value ...] | run --file")
        if self.depth >= SCRIPT_MAX_DEPTH:
            raise CommandError(f"scripts can call scripts {SCRIPT_MAX_DEPTH} deep at most")
        if w[0] == "--file":
            if not file:
                raise CommandError("pick a file to run", "In the browser, run --file opens a file picker.")
            body, label, args = _file_bytes(file, SCRIPT_MAX_BYTES).decode("utf-8", "replace"), file.get("name") or "file", w[1:]
        else:
            if not SCRIPT_NAME.match(w[0]):
                raise CommandError("script names are lowercase letters, digits, ., - and _")
            s = await self.api("GET", f"/strata/v1/projects/{self.pid}/terminal/scripts/{_seg(w[0])}")
            body, label, args = s["body"], w[0], w[1:]
        variables = {i["name"]: i["value"] for i in
                     (await self.api("GET", f"/strata/v1/projects/{self.pid}/terminal/variables"))["items"]}
        variables.update({"PROJECT_ID": self.pid, "BRANCH": self.branch or "main"})
        for a in args:
            k, eq, v = a.partition("=")
            if not eq or not VAR_NAME.match(k):
                raise CommandError(f"arguments are NAME=value, not {a[:40]!r}")
            variables[k] = v
        stop_on_error = True
        self.depth += 1
        if self.depth == 1:
            self.lines_run = 0
        failed = 0
        try:
            for n, line in enumerate(_lines(body), 1):
                stripped = line.strip()
                if stripped in ("set -e", "set +e"):
                    stop_on_error = stripped == "set -e"
                    continue
                if not stripped or stripped.startswith("#"):
                    continue
                self.lines_run += 1
                if self.lines_run > SCRIPT_MAX_LINES:
                    raise CommandError(f"a run executes at most {SCRIPT_MAX_LINES} lines")
                await out(f"{label}:{n}> {stripped[:300]}", "dim")
                ok = await self.run_line(stripped, out, variables=variables, in_script=True)
                if not ok:
                    failed += 1
                    if stop_on_error:
                        raise CommandError(f"{label} stopped at line {n} (set +e to continue past errors)")
        finally:
            self.depth -= 1
        await out(f"{label} finished" + (f" with {failed} failed line(s)" if failed else "") + ".",
                  "warn" if failed else "ok")

    async def cmd_history(self, rest, out, **_):
        try:
            n = max(1, min(int(rest.strip() or 50), 500))
        except ValueError:
            n = 50
        h = await self.api("GET", f"/strata/v1/projects/{self.pid}/terminal/history", params={"limit": n})
        items = h["items"]
        await out("\n".join(f"{i + 1:>5}  {c}" for i, c in enumerate(items)) if items else "No history yet.")

    # -- AWS
    async def cmd_functions(self, rest, out, **_):
        from ..functions import terminal as FT

        await FT.run(self, rest, out)

    async def cmd_aws(self, rest, out, *, file=None, **_):
        w = T.split(rest)
        if not w:
            raise CommandError("usage: aws <service> <operation> [--param value ...]", "Or: aws status")
        base = f"/strata/v1/projects/{self.pid}/aws"
        sub = w[0]
        if sub == "status":
            st = await self.api("GET", base)
            c = st.get("connection")
            if not st.get("configured"):
                await out("The AWS integration isn't set up on this server.", "warn")
                return
            if not c:
                await out("Not connected. An owner connects an AWS account in Settings, Integrations, AWS.", "dim")
                return
            rows = [["status", c["status"]], ["role", c.get("role_arn") or "(none yet)"],
                    ["account", c.get("account_id") or ""], ["default region", c["default_region"]],
                    ["regions", ", ".join(c.get("regions") or []) or "all"],
                    ["operations", "any the role allows" if c.get("widened") else "the default allow-list"],
                    ["verified", c.get("verified_at") or "never"], ["linked resources", str(len(st.get("resources") or []))]]
            await out(T.table(["", ""], rows).split("\n", 2)[2])
            return
        if sub == "verify":
            r = await self.api("POST", base + ":verify")
            await out(f"Verified: {r['identity']['arn']} (account {r['identity']['account']}).", "ok")
            return
        if sub == "resources":
            st = await self.api("GET", base)
            items = st.get("resources") or []
            await out(T.table(["kind", "name", "region", "arn"], [[r["kind"], r["name"], r.get("region") or "", r["arn"]]
                                                               for r in items]) if items else "No linked resources.")
            return
        if sub == "link":
            f, a = T.flags(w[1:], {"label": True})
            if not a:
                raise CommandError("usage: aws link <arn> [--label text]")
            r = await self.api("POST", base + "/resources", body={"arn": a[0], "label": f.get("label")})
            await out(f"Linked {r['kind']} {r['name']}" + (f" ({r['region']})" if r.get("region") else "") + ".", "ok")
            return
        if sub == "unlink":
            if len(w) < 2:
                raise CommandError("usage: aws unlink <arn|id>")
            st = await self.api("GET", base)
            hit = next((r for r in st.get("resources") or [] if w[1] in (r["arn"], r["id"])), None)
            if hit is None:
                raise CommandError("that resource isn't linked")
            await self.api("DELETE", f"{base}/resources/{hit['id']}")
            await out(f"Unlinked {hit['arn']}.", "ok")
            return
        if sub == "console":
            f, a = T.flags(w[1:], {"region": True})
            r = await self.api("POST", base + "/console", body={"page": a[0] if a else "home", "region": f.get("region")})
            # A credential for 15 minutes: shown as a link to click, never as text, never kept.
            await out.event({"type": "link", "url": r["url"], "text": "Open the AWS console (sign-in link, valid 15 minutes)"})
            return
        if len(w) < 2:
            raise CommandError("usage: aws <service> <operation> [--param value ...]")
        service, operation = w[0], w[1]
        f, args = T.flags(w[2:], {"region": True, "output": True, "reveal": False, "max-items": True})
        body: dict = {"service": service, "operation": operation, "args": args, "region": f.get("region"),
                      "reveal": bool(f.get("reveal"))}
        if f.get("max-items"):
            try:
                body["max_items"] = int(f["max-items"])
            except ValueError:
                raise CommandError("--max-items takes a number") from None
        if service == "s3" and operation == "put-object":
            if not file:
                raise CommandError("pick a file to upload", "In the browser, this opens a file picker.")
            body["body_b64"] = base64.b64encode(_file_bytes(file)).decode()
        r = await self.api("POST", base + "/call", body=body)
        result = r.get("result")
        if r.get("body_b64") is not None:
            await out.event({"type": "download", "name": r.get("body_name") or "object",
                             "content_type": (result or {}).get("ContentType") or "application/octet-stream",
                             "b64": r["body_b64"]})
        shown = _table_of(result) if f.get("output") == "table" else None
        if shown:
            await out(shown)
        else:
            await out(json.dumps(result, indent=2, default=str, ensure_ascii=False), raw=bool(f.get("reveal")))
        if r.get("masked"):
            await out(f"(hidden: {', '.join(r['masked'])}; --reveal shows them, owners only, audited)", "dim")
        if r.get("truncated"):
            await out("(truncated: more results than shown; narrow it, or use --max-items)", "dim")

    # ---- completion ----------------------------------------------------------------------------------------

    async def complete(self, line: str) -> dict:
        words = line.split(" ")
        cur = words[-1]
        start = len(line) - len(cur)
        if len(words) == 1:
            return {"start": start, "items": [c for c in COMMANDS if c.startswith(cur)]}
        cmd = words[0]
        if len(words) == 2 and cmd in SUBCOMMANDS:
            items = [s for s in SUBCOMMANDS[cmd] if s.startswith(cur)]
            if cmd != "sql" or items:
                return {"start": start, "items": items}
        names: list[str] = []
        try:
            if cmd in ("describe", "sql") or (cmd == "rest" and len(words) == 3):
                ts, cached = self.table_names
                if time.monotonic() - ts > 60:
                    await self._tables()
                names = self.table_names[1]
                if cmd == "rest":
                    names = ["/" + n for n in names]
            elif cmd == "run" or (cmd == "script" and len(words) == 3):
                names = [s["name"] for s in (await self.api("GET", f"/strata/v1/projects/{self.pid}/terminal/scripts"))["items"]]
            elif cmd == "branch" and len(words) == 3:
                names = ["main"] + [b["name"] for b in (await self._branches())[1] if b["name"] != "main"]
            elif cmd == "aws" and len(words) == 3:
                from ..aws.catalog import DEFAULT_ALLOWED

                names = [op for op in DEFAULT_ALLOWED.get(words[1], {}) if "*" not in op]
        except (CommandError, errors.ControlPlaneError):
            names = []
        return {"start": start, "items": [n for n in names if n.lower().startswith(cur.lower())][:100]}


def _seg(name: str) -> str:
    """A command's target (a name or an id) as exactly one path segment: "/" and "%" encoded, and
    "." or ".." (which a URL resolves to this directory or its parent) refused."""
    from urllib.parse import quote

    name = str(name)
    if name in ("", ".", ".."):
        raise CommandError(f"not a valid name: {name[:40]!r}")
    return quote(name, safe="")


def _enc_path(p: str) -> str:
    """An object path: each segment encoded; "." and ".." segments refused (a URL would resolve
    them, out of the bucket)."""
    from urllib.parse import quote

    segs = p.split("/")
    if any(s in (".", "..") for s in segs):
        raise CommandError("object paths can't contain . or .. segments")
    return "/".join(quote(s, safe="") for s in segs)


def _file_bytes(file: dict, limit: int = MAX_FILE) -> bytes:
    try:
        data = base64.b64decode(str(file.get("b64") or ""), validate=True)
    except ValueError:
        raise CommandError("the file couldn't be read") from None
    if len(data) > limit:
        raise CommandError(f"files up to {limit // 1024 ** 2 or 1} MB here" if limit >= 1024 ** 2
                           else f"files up to {limit // 1024} KB here")
    return data


_REST_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.,:;=&*()!~'+@$%")


def _rest_path_ok(path: str) -> bool:
    """`rest`'s path stays under /rest/v1: it starts with one /, so it holds no scheme or host, and
    has no .., //, backslash, space or encoded . / \\ NUL. The table part may use letters beyond
    ASCII (a table named café); the query string, sent as parameters, also PostgREST's double
    quotes (in.("a,b")) and any printable text (name=eq.Zürich)."""
    if not path.startswith("/") or ".." in path or "//" in path or re.search(r"%(2e|2f|5c|00)", path, re.I):
        return False
    table, _, query = path.partition("?")
    return (all(c in _REST_CHARS or (ord(c) > 127 and c.isalnum()) for c in table[1:])
            and all(c in _REST_CHARS or c in '?"' or (ord(c) > 127 and c.isprintable()) for c in query))


def _lines(body: str):
    """Script lines, one per line of the editor so the n-th is line n there ("stopped at line n"); a
    line ending with a backslash continues on the next: the joined line comes at the line it starts
    on, and each line it took in after that comes as an empty line (skipped)."""
    buf, joined = "", 0
    for raw in body.splitlines():
        if raw.endswith("\\") and not raw.endswith("\\\\"):
            buf += raw[:-1] + " "
            joined += 1
            continue
        yield buf + raw
        yield from [""] * joined
        buf, joined = "", 0
    if buf:
        yield buf
        yield from [""] * (joined - 1)


_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]{0,63})\}")


def substitute(line: str, variables: dict) -> str:
    """${NAME} from the script's variables (not a shell: no $NAME, no defaults, no commands)."""
    def one(m):
        if m.group(1) not in variables:
            raise CommandError(f"unset variable ${{{m.group(1)}}}", "Set it with var set, or pass NAME=value to run.")
        return str(variables[m.group(1)])

    return _VAR.sub(one, line)


def _table_of(result) -> str | None:
    """An AWS result's main list as a table, when it has one."""
    if not isinstance(result, dict):
        return None
    lists = [(k, v) for k, v in result.items() if isinstance(v, list) and v and all(isinstance(x, dict) for x in v)]
    if not lists:
        return None
    k, items = max(lists, key=lambda kv: len(kv[1]))
    cols, rows = T.records(items)
    cols = [c for c in cols if not all(isinstance(r.get(c), (dict, list)) for r in items)][:8] or cols[:8]
    return T.table(cols, [[it.get(c) for c in cols] for it in items])
