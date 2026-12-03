"""The most any request body may be, app-wide (TM-CACHE-6, and every route that reads a body).

A route's own limit (a plan's cache request, a notebook import, a webhook) is usually smaller and
still applies; this is the ceiling under all of them, so no route that forgets a limit, and no
dependency that reads a body before its route checks a credential, can be made to hold an
arbitrarily large body in an API process.

    CP_MAX_BODY_BYTES    the ceiling (default 16 MB)

Routes that legitimately take more say so in LARGER (Storage's object uploads: dataplane.py's
MAX_OBJECT_BYTES, plus room for a multipart envelope). A declared Content-Length over the limit is
refused before anything is read; a body without one (chunked) is counted as it is read and refused
the moment it passes the limit: 413, `payload_too_large`, whatever the route would have answered.
Pure ASGI: nothing is read here that the route doesn't read itself.
"""
from __future__ import annotations

import json
import re

DEFAULT_MAX_BODY_BYTES = 16 * 1024 ** 2


def larger() -> list[tuple[re.Pattern, frozenset, int]]:
    from .strata.dataplane import MAX_OBJECT_BYTES

    return [
        # Storage: an object up to MAX_OBJECT_BYTES, as the body or in a multipart form.
        (re.compile(r"^/p/[^/]+/storage/v1/object/"), frozenset({"POST", "PUT"}), MAX_OBJECT_BYTES + 64 * 1024),
    ]


class TooLarge(Exception):
    pass


def _refusal(limit: int) -> tuple[dict, dict]:
    from . import errors

    exc = errors.PayloadTooLarge(f"the request body is larger than {limit // 1024 ** 2} MB",
                                 next_step="Send a smaller request.", limit_bytes=limit)
    # The top-level message and code too, as the data plane's errors carry them (supabase-js reads them).
    body = json.dumps({"message": exc.message, "code": exc.code, **exc.body()}).encode()
    start = {"type": "http.response.start", "status": 413,
             "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                         (b"connection", b"close")]}
    return start, {"type": "http.response.body", "body": body}


class BodyLimit:
    def __init__(self, app, default: int = DEFAULT_MAX_BODY_BYTES, rules=None):
        self.app = app
        self.default = int(default)
        self.rules = larger() if rules is None else rules

    def limit_for(self, method: str, path: str) -> int:
        for pattern, methods, n in self.rules:
            if method in methods and pattern.match(path):
                return max(self.default, n)
        return self.default

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = self.limit_for(scope.get("method", "GET"), scope.get("path", ""))
        for k, v in scope.get("headers") or []:
            if k == b"content-length":
                if not v.isdigit() or int(v) > limit:
                    for m in _refusal(limit):
                        await send(m)
                    return
        state = {"read": 0, "over": False, "started": False, "answered": False}

        async def recv():
            msg = await receive()
            if msg.get("type") == "http.request":
                state["read"] += len(msg.get("body") or b"")
                if state["read"] > limit:
                    state["over"] = True
                    raise TooLarge()
            return msg

        async def snd(msg):
            if state["over"]:
                # Whatever the route made of a body cut short, the answer is ours.
                if msg.get("type") == "http.response.start" and not state["started"]:
                    state["started"] = state["answered"] = True
                    for m in _refusal(limit):
                        await send(m)
                return
            if msg.get("type") == "http.response.start":
                state["started"] = True
            await send(msg)

        try:
            await self.app(scope, recv, snd)
        except Exception:
            if not state["over"]:
                raise
        if state["over"] and not state["answered"] and not state["started"]:
            for m in _refusal(limit):
                await send(m)
