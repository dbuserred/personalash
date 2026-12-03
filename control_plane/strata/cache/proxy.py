"""The TLS front of Strata Cache's direct Redis-protocol access (deploy/aws/k8s/cache.yaml, Deployment
`cache-proxy`, behind a Network Load Balancer on AWS that keeps the client's address).

    python -m control_plane.strata.cache.proxy

    CP_STRATA_CACHE_URL                  the cache (redis://cache.cp-cache.svc:6379); no password in it
    CP_STRATA_CACHE_PROXY_PASSWORD       the `cp-proxy` ACL user's password
    CP_STRATA_CACHE_PROXY_LISTEN         host:port to listen on (default 0.0.0.0:6380)
    CP_STRATA_CACHE_TLS_CERT_FILE        the server certificate (PEM; chain first) and ...
    CP_STRATA_CACHE_TLS_KEY_FILE         ... its key (files, never argv)
    CP_STRATA_CACHE_PROXY_REPLICAS       how many replicas share a project's connection limit (default 1)

What it enforces, before a byte reaches the cache:

  * TLS 1.2+ only.
  * The first command signs in: AUTH <user> <password>, or HELLO <ver> AUTH <user> <password> (the
    default user is off on the server; one-argument AUTH is refused). Nothing else is forwarded
    before it. A later AUTH or HELLO closes the connection: one connection is one project.
  * The user's entry (`_cp:proxy:user:<project>`, written by the control plane while direct access
    is on) must exist and be on, and the client's address must be in the project's allow-list
    (empty: nobody). Every refusal looks the same to the client (WRONGPASS).
  * The plan's connections (shared evenly between the replicas) and commands a second (counted on
    the cache in the same per-second counter as the HTTP API's, so the two share one budget; over
    it, the proxy stops reading from the project's connections until the next second).

The cache itself still checks the password and enforces the project's ACL user (key pattern,
command allow-list), so this is the second fence, not the only one. Turning direct access off,
rotating the password, a pause and a transfer close connections from the server side (CLIENT KILL
USER); the proxy closes the client's side when the cache's closes.

Never logged: passwords, commands, keys, values. Logged: connection opened/refused (project,
client address, reason), closed (bytes each way).
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import signal
import ssl
import time
from urllib.parse import urlsplit

log = logging.getLogger("control_plane.strata.cache.proxy")

FIRST_TIMEOUT_S = 10
MAX_FIRST_BYTES = 4096
MAX_HEADER = 64           # bytes in a RESP header line (`*<n>`/`$<n>`)
MAX_INLINE = 64 * 1024    # an inline command's line
FLUSH_EVERY_S = 0.1
REFUSED = b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"


class ProtocolError(Exception):
    pass


# ---- RESP, as much as the proxy needs -------------------------------------------------------------------

def parse_first(buf: bytes) -> tuple[list[bytes], int] | None:
    """One complete command at the start of buf: (args, bytes used); None while incomplete."""
    if not buf:
        return None
    if buf[:1] != b"*":
        end = buf.find(b"\n")
        if end < 0:
            if len(buf) > MAX_FIRST_BYTES:
                raise ProtocolError("first command too long")
            return None
        return buf[:end].strip().split(), end + 1
    end = buf.find(b"\r\n")
    if end < 0:
        return None
    try:
        n = int(buf[1:end])
    except ValueError:
        raise ProtocolError("bad array header") from None
    if n < 1 or n > 16:
        raise ProtocolError("unexpected first command")
    pos, args = end + 2, []
    for _ in range(n):
        end = buf.find(b"\r\n", pos)
        if end < 0:
            return None
        if buf[pos:pos + 1] != b"$":
            raise ProtocolError("bad bulk header")
        try:
            ln = int(buf[pos + 1:end])
        except ValueError:
            raise ProtocolError("bad bulk length") from None
        if ln < 0 or ln > MAX_FIRST_BYTES:
            raise ProtocolError("bad bulk length")
        start = end + 2
        if len(buf) < start + ln + 2:
            return None
        args.append(buf[start:start + ln])
        pos = start + ln + 2
    return args, pos


def credentials(args: list[bytes]) -> tuple[str, str] | None:
    """(user, password) of a sign-in command, or None if it isn't one the proxy accepts."""
    if not args:
        return None
    name = args[0].lower()
    if name == b"auth" and len(args) == 3:
        return args[1].decode("utf-8", "replace"), args[2].decode("utf-8", "replace")
    if name == b"hello" and len(args) >= 5:
        up = [a.lower() for a in args]
        if b"auth" in up:
            i = up.index(b"auth")
            if i + 2 < len(args):
                return args[i + 1].decode("utf-8", "replace"), args[i + 2].decode("utf-8", "replace")
    return None


class Commands:
    """Counts the commands in a client's stream (incrementally, never holding a value) and names
    each one, so a later AUTH or HELLO is caught."""

    def __init__(self):
        self.state = "start"
        self.line = bytearray()
        self.args_left = 0
        self.argi = 0
        self.remaining = 0
        self.name = bytearray()

    def feed(self, data: bytes) -> list[bytes]:
        names: list[bytes] = []
        i, n = 0, len(data)
        while i < n:
            st = self.state
            if st in ("start", "bulkhdr"):
                j = data.find(b"\n", i)
                chunk = data[i:] if j < 0 else data[i:j + 1]
                self.line += chunk
                limit = MAX_INLINE if (st == "start" and self.line[:1] != b"*") else MAX_HEADER
                if len(self.line) > limit:
                    raise ProtocolError("line too long")
                if j < 0:
                    return names
                i = j + 1
                line = bytes(self.line).rstrip(b"\r\n")
                self.line.clear()
                if st == "start" and not line.startswith(b"*"):
                    parts = line.split()
                    if parts:
                        names.append(parts[0].lower()[:32])
                    continue
                if st == "start":
                    try:
                        self.args_left = int(line[1:])
                    except ValueError:
                        raise ProtocolError("bad array header") from None
                    self.argi = 0
                    self.name.clear()
                    self.state = "bulkhdr" if self.args_left > 0 else "start"
                    continue
                # bulkhdr
                if not line.startswith(b"$"):
                    raise ProtocolError("bad bulk header")
                try:
                    ln = int(line[1:])
                except ValueError:
                    raise ProtocolError("bad bulk length") from None
                if ln < 0:
                    raise ProtocolError("bad bulk length")
                self.remaining = ln + 2
                self.state = "bulkbody"
            else:  # bulkbody: skipped, except the command's name
                take = min(self.remaining, n - i)
                if self.argi == 0 and len(self.name) < 32:
                    self.name += data[i:i + min(take, 32 - len(self.name))]
                i += take
                self.remaining -= take
                if self.remaining == 0:
                    if self.argi == 0:
                        names.append(bytes(self.name).rstrip(b"\r\n").lower())
                    self.argi += 1
                    self.args_left -= 1
                    self.state = "bulkhdr" if self.args_left > 0 else "start"
        return names


# ---- the proxy -------------------------------------------------------------------------------------------------

def allowed(addr: str, cidrs: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    for c in cidrs:
        try:
            if ip in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


class Upstream:
    """Where the cache is, and the proxy's own connection for lookups and counters."""

    def __init__(self, url: str, password: str):
        u = urlsplit(url)
        self.host, self.port = u.hostname or "127.0.0.1", u.port or 6379
        self.tls = u.scheme == "rediss"
        self.password = password
        self._lock = asyncio.Lock()
        self._conn = None

    async def open(self):
        ctx = ssl.create_default_context() if self.tls else None
        return await asyncio.open_connection(self.host, self.port, ssl=ctx)

    async def call(self, *argv: str):
        """One command on the proxy's own connection (as cp-proxy)."""
        async with self._lock:
            for attempt in (0, 1):
                try:
                    if self._conn is None:
                        r, w = await self.open()
                        w.write(_pack(["AUTH", "cp-proxy", self.password]))
                        await w.drain()
                        reply = await _read_reply(r)
                        if isinstance(reply, ProtocolError):
                            w.close()
                            raise ConnectionError("the cache refused the proxy's user")
                        self._conn = (r, w)
                    r, w = self._conn
                    w.write(_pack(list(argv)))
                    await w.drain()
                    return await asyncio.wait_for(_read_reply(r), 5)
                except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                    if self._conn is not None:
                        self._conn[1].close()
                    self._conn = None
                    if attempt:
                        raise
        return None


def _pack(argv: list) -> bytes:
    out = [b"*%d\r\n" % len(argv)]
    for a in argv:
        b = a if isinstance(a, bytes) else str(a).encode()
        out.append(b"$%d\r\n%s\r\n" % (len(b), b))
    return b"".join(out)


async def _read_reply(r):
    line = await r.readuntil(b"\r\n")
    t, body = line[:1], line[1:-2]
    if t == b"+":
        return body
    if t == b"-":
        return ProtocolError(body.decode("utf-8", "replace"))
    if t == b":":
        return int(body)
    if t == b"$":
        n = int(body)
        if n < 0:
            return None
        data = await r.readexactly(n + 2)
        return data[:-2]
    if t == b"*":
        n = int(body)
        return None if n < 0 else [await _read_reply(r) for _ in range(n)]
    if t == b"%":  # RESP3 map (not used by the proxy's own connection)
        n = int(body)
        return [await _read_reply(r) for _ in range(2 * n)]
    raise ProtocolError("unexpected reply")


class Meter:
    """Commands a second per project, shared with the HTTP API through `_cp:ops:<project>:<second>`."""

    def __init__(self, up: Upstream):
        self.up = up
        self.pending: dict[str, int] = {}
        self.seen: dict[str, tuple[int, int]] = {}  # project -> (second, total on the cache)
        self.limit: dict[str, int] = {}

    async def take(self, pid: str, n: int, limit: int) -> None:
        self.limit[pid] = limit
        while True:
            sec = int(time.time())
            known_sec, total = self.seen.get(pid, (sec, 0))
            total = total if known_sec == sec else 0
            if total + self.pending.get(pid, 0) + n <= limit or n > limit:
                self.pending[pid] = self.pending.get(pid, 0) + n
                return
            await asyncio.sleep(max(0.01, sec + 1 - time.time()))

    async def flush_forever(self) -> None:
        while True:
            await asyncio.sleep(FLUSH_EVERY_S)
            batch, self.pending = self.pending, {}
            sec = int(time.time())
            for pid, n in batch.items():
                key = f"_cp:ops:{pid}:{sec}"
                try:
                    total = await self.up.call("INCRBY", key, str(n))
                    await self.up.call("EXPIRE", key, "2")
                    if isinstance(total, int):
                        self.seen[pid] = (sec, total)
                except (OSError, ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                    log.warning("cache proxy: counting commands failed")


class Proxy:
    def __init__(self, up: Upstream, replicas: int = 1):
        self.up = up
        self.replicas = max(1, replicas)
        self.meter = Meter(up)
        self.conns: dict[str, int] = {}

    async def lookup(self, user: str) -> dict | None:
        if not user.startswith("prj_") or len(user) != 24:
            return None
        reply = await self.up.call("HGETALL", f"_cp:proxy:user:{user}")
        if not isinstance(reply, list) or not reply:
            return None
        h = {reply[i].decode(): reply[i + 1].decode() for i in range(0, len(reply) - 1, 2)}
        try:
            return {"project": h["project"], "on": h.get("on") == "1", "cidrs": json.loads(h.get("cidrs") or "[]"),
                    "connections": int(h.get("connections") or 0), "ops_per_s": int(h.get("ops_per_s") or 0)}
        except (KeyError, ValueError):
            return None

    async def handle(self, cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        peer = cw.get_extra_info("peername") or ("?", 0)
        addr = str(peer[0])
        pid = None
        uw = None
        try:
            buf = b""
            first = None
            deadline = time.monotonic() + FIRST_TIMEOUT_S
            while first is None:
                left = deadline - time.monotonic()
                if left <= 0 or len(buf) > MAX_FIRST_BYTES:
                    raise ProtocolError("no sign-in")
                chunk = await asyncio.wait_for(cr.read(1024), left)
                if not chunk:
                    return
                buf += chunk
                first = parse_first(buf)
            args, used = first
            creds = credentials(args)
            if creds is None:
                cw.write(b"-NOAUTH Authentication required: send AUTH <user> <password> first.\r\n")
                log.info("cache proxy: refused %s: the first command didn't sign in", addr)
                return
            entry = await self.lookup(creds[0])
            if entry is None or not entry["on"] or entry["project"] != creds[0]:
                cw.write(REFUSED)
                log.info("cache proxy: refused %s: no direct access for that user", addr)
                return
            if not allowed(addr, entry["cidrs"]):
                cw.write(REFUSED)
                log.info("cache proxy: refused %s for %s: not on the allow-list", addr, entry["project"])
                return
            pid = entry["project"]
            cap = max(1, -(-entry["connections"] // self.replicas))
            if self.conns.get(pid, 0) >= cap:
                cw.write(b"-ERR max number of clients reached for this project\r\n")
                log.info("cache proxy: refused %s for %s: connection limit (%d)", addr, pid, cap)
                pid = None
                return
            self.conns[pid] = self.conns.get(pid, 0) + 1
            ur, uw = await self.up.open()
            uw.write(buf[:used])
            await uw.drain()
            log.info("cache proxy: %s connected from %s", pid, addr)
            await self._pipe(pid, entry["ops_per_s"], cr, cw, ur, uw, buf[used:])
        except ProtocolError as exc:
            log.info("cache proxy: closed %s: %s", addr, exc)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            if pid is not None:
                self.conns[pid] = max(0, self.conns.get(pid, 1) - 1)
            for w in (cw, uw):
                if w is not None:
                    try:
                        await w.drain()
                    except (OSError, ConnectionError):
                        pass
                    w.close()

    async def _pipe(self, pid, limit, cr, cw, ur, uw, rest: bytes) -> None:
        cmds = Commands()

        async def up():
            pending = rest
            while True:
                data = pending if pending else await cr.read(65536)
                pending = b""
                if not data:
                    break
                names = cmds.feed(data)
                for nm in names:
                    if nm in (b"auth", b"hello"):
                        raise ProtocolError("a second sign-in on one connection")
                if names:
                    await self.meter.take(pid, len(names), limit)
                uw.write(data)
                await uw.drain()

        async def down():
            while True:
                data = await ur.read(65536)
                if not data:
                    break
                cw.write(data)
                await cw.drain()

        tasks = [asyncio.ensure_future(up()), asyncio.ensure_future(down())]
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        for t in done:
            exc = t.exception()
            if isinstance(exc, ProtocolError):
                raise exc


def tls_context(cert_file: str, key_file: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_file, key_file)
    return ctx


async def serve(env=os.environ) -> None:
    url = env.get("CP_STRATA_CACHE_URL", "").strip()
    password = env.get("CP_STRATA_CACHE_PROXY_PASSWORD", "")
    if not url or not password:
        raise SystemExit("CP_STRATA_CACHE_URL and CP_STRATA_CACHE_PROXY_PASSWORD must be set")
    host, _, port = env.get("CP_STRATA_CACHE_PROXY_LISTEN", "0.0.0.0:6380").rpartition(":")
    ctx = tls_context(env["CP_STRATA_CACHE_TLS_CERT_FILE"], env["CP_STRATA_CACHE_TLS_KEY_FILE"])
    proxy = Proxy(Upstream(url, password), int(env.get("CP_STRATA_CACHE_PROXY_REPLICAS", "1") or 1))
    server = await asyncio.start_server(proxy.handle, host or "0.0.0.0", int(port), ssl=ctx,
                                        ssl_handshake_timeout=FIRST_TIMEOUT_S)
    flusher = asyncio.ensure_future(proxy.meter.flush_forever())
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    log.info("cache proxy listening on %s:%s", host or "0.0.0.0", port)
    async with server:
        await stop.wait()
    flusher.cancel()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(serve())


if __name__ == "__main__":
    main()
