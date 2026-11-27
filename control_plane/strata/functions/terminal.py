"""The terminal's `functions` command. It calls the Functions API in-process, as the person, so it
has exactly their permissions (and the API's audit, rate limits and operations).

  functions [list]
  functions deploy <name> [--template hello|rest|webhook|scheduled] [--runtime node|python]
  functions invoke <name> ['<json payload>']
  functions logs <name> [--minutes n] [--tail]
  functions delete <name> --yes
"""
from __future__ import annotations

import asyncio
import json
import time

USAGE = ("functions list | deploy <name> [--template t] [--runtime node|python] | invoke <name> '<json>' | "
         "logs <name> [--minutes n] [--tail] | delete <name> --yes")
RUNTIME_ALIASES = {"node": "nodejs22.x", "nodejs": "nodejs22.x", "nodejs22.x": "nodejs22.x",
                   "python": "python3.13", "py": "python3.13", "python3.13": "python3.13"}
TAIL_EVERY_S = 2.0
TAIL_FOR_S = 100.0


async def run(sess, rest: str, out) -> None:
    from ...strata.terminal import text as T
    from ...strata.terminal.session import CommandError

    w = T.split(rest)
    sub = w[0] if w else "list"
    base = f"/strata/v1/projects/{sess.pid}/functions"
    if sub == "list":
        st = await sess.api("GET", base)
        aws = st["aws"]
        if not aws.get("configured"):
            await out("The AWS integration isn't set up on this server.", "warn")
            return
        if not aws.get("connected"):
            await out("Not connected to AWS. An owner connects an account in Settings, Integrations, AWS "
                      "(pick the Functions permissions).", "dim")
        items = st.get("functions") or []
        if not items:
            await out("No functions yet. Try: functions deploy hello", "dim")
            return
        rows = [[f["name"], f["runtime_label"], f["status"], f.get("url") or "", f.get("schedule") or "",
                 f["aws_name"]] for f in items]
        await out(T.table(["name", "runtime", "status", "url", "schedule", "lambda"], rows))
        return
    if len(w) < 2:
        raise CommandError("usage: " + USAGE)
    name = w[1]
    from urllib.parse import quote

    path = f"{base}/{quote(name, safe='')}"
    if sub == "deploy":
        f, _ = T.flags(w[2:], {"template": True, "runtime": True})
        runtime = RUNTIME_ALIASES.get(str(f.get("runtime") or "node").lower())
        if runtime is None:
            raise CommandError("--runtime is node or python")
        exists = True
        try:
            await sess.api("GET", path)
        except CommandError as exc:
            if exc.status != 404:
                raise
            exists = False
        if exists and f.get("template"):
            raise CommandError(f"{name} exists already: `functions deploy {name}` deploys it again as it is",
                               "Change its code on the Functions page, or delete it first.")
        await out(("Deploying " if exists else "Creating and deploying ") + name + "…", "dim")
        r = await sess.api("POST", path + ":deploy") if exists else await sess.api(
            "POST", base, body={"name": name, "template": f.get("template") or "hello", "runtime": runtime})
        await _report(r, out)
        return
    if sub == "invoke":
        raw = " ".join(w[2:]).strip() or "{}"
        try:
            payload = json.loads(raw)
        except ValueError:
            raise CommandError("the payload isn't JSON", "e.g. functions invoke hello '{\"name\": \"Ada\"}'") from None
        r = await sess.api("POST", path + ":invoke", body={"payload": payload})
        err = r.get("function_error")
        await out(f"status {r.get('status_code')}" + (f", function error: {err}" if err else ""), "err" if err else "ok")
        res = r.get("result")
        await out(res if isinstance(res, str) else json.dumps(res, indent=2))
        figures = [f"{k.replace('_', ' ')} {r[k]}" for k in ("duration_ms", "billed_ms", "memory_mb", "max_memory_used_mb")
                   if r.get(k) is not None]
        if figures:
            await out(", ".join(figures), "dim")
        if r.get("logs"):
            await out("--- log tail ---", "dim")
            await out(r["logs"].rstrip("\n"))
        return
    if sub == "logs":
        f, _ = T.flags(w[2:], {"minutes": True, "tail": False})
        try:
            minutes = int(f.get("minutes") or 60)
        except ValueError:
            raise CommandError("--minutes takes a number") from None
        seen: set = set()
        last = {"ts": None}

        async def page(first: bool):
            params = {"minutes": minutes, "limit": 200}
            if last["ts"]:
                params["start_ms"] = last["ts"]
            r = await sess.api("GET", path + "/logs", params=params)
            new = [e for e in r.get("events") or [] if (e["ts"], e["message"]) not in seen]
            if first and not new:
                await out(r.get("note") or f"No log events in the last {minutes} minutes.", "dim")
            for e in new:
                seen.add((e["ts"], e["message"]))
                last["ts"] = max(last["ts"] or 0, e["ts"])
                await out(f"{e['timestamp'][:19].replace('T', ' ')}  {e['message']}")

        await page(True)
        if f.get("tail"):
            await out("Following new events (Ctrl+C to stop).", "dim")
            t0 = time.monotonic()
            while time.monotonic() - t0 < TAIL_FOR_S:
                await asyncio.sleep(TAIL_EVERY_S)
                await page(False)
        return
    if sub == "delete":
        if "--yes" not in w[2:]:
            raise CommandError(f"this deletes the Lambda function in your AWS account: functions delete {name} --yes")
        r = await sess.api("DELETE", path)
        op = r.get("operation")
        if op is None or op.get("state") == "succeeded":
            await out(f"Deleted {name}.", "ok")
        else:
            await _report(r, out)
        return
    raise CommandError("usage: " + USAGE)


async def _report(r: dict, out) -> None:
    fn, op = r.get("function") or {}, r.get("operation") or {}
    state = op.get("state")
    if state == "succeeded":
        await out(f"Deployed {fn.get('name')} as {fn.get('aws_name')} ({fn.get('runtime_label')}, {fn.get('region')}).", "ok")
        if fn.get("url"):
            await out(f"URL ({fn.get('url_auth_live')}): {fn['url']}")
        await out(f"Try: functions invoke {fn.get('name')} '{{}}'", "dim")
        return
    fail = op.get("failure") or {}
    if state == "failed":
        await out(f"The deploy failed: {fail.get('reason') or fn.get('status_detail') or ''}", "err")
        if fail.get("next_step"):
            await out(fail["next_step"], "dim")
        await out(f"Operation {op.get('id')}: retry it on the Operations page once fixed.", "dim")
        return
    await out(f"Operation {op.get('id')} is {state}; `functions list` shows when it's done.", "dim")
