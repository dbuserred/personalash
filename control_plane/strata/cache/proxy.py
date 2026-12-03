"""The TLS front of Strata Cache's direct Redis-protocol access (deploy/aws/k8s/cache.yaml, Deployment
`cache-proxy`, behind a Network Load Balancer on AWS that keeps the client's address).

    python -m control_plane.strata.cache.proxy

    CP_STRATA_CACHE_URL                  the cache (redis://cache.cp-cache.svc:6379); no password in it
    CP_STRATA_CACHE_PROXY_PASSWORD       the `cp-proxy` ACL user's password
    CP_STRATA_CACHE_PROXY_LISTEN         host:port to listen on (default 0.0.0.0:6380)
    CP_STRATA_CACHE_TLS_CERT_FILE        the server certificate (PEM; chain first) and ...
    CP_STRATA_CACHE_TLS_KEY_FILE         ... its key (files, never argv)
    CP_STRATA_CACHE_PROXY_REPLICAS       how many replicas share the connection limits (default 1)
    CP_STRATA_CACHE_PROXY_MAX_UPSTREAM   connections to the cache for every project together, across the
                                         replicas (default 3000: the server's maxclients, 4000, less a
                                         reserve for the control plane, the proxy's own and the exporter)

What it enforces, before a byte reaches the cache:

  * TLS 1.2+ only. The Redis protocol's arrays only (RESP): inline commands (`PING\\r\\n`, which the
    server splits with quotes and escapes of its own) are refused, so the proxy and the server
    always agree on what a command and its name are.
  * The first command signs in: AUTH <user> <password>, or HELLO <ver> AUTH <user> <password> with
    exactly one AUTH clause (the server would sign in with the last). The user must be a project
    (`prj_...`): the platform's users (cp-admin, cp-proxy, cp-exporter) can never be reached from
    here. Nothing else is forwarded before it. A later AUTH or HELLO, in any letter case, closes the
    connection: one connection is one project.
  * The user's entry (`_cp:proxy:user:<project>`, written by the control plane while direct access
    is on) must exist and be on, and the client's address must be in the project's allow-list
    (empty: nobody). Every refusal looks the same to the client (WRONGPASS).
  * The plan's connections (shared evenly between the replicas), and a budget for every project
    together that leaves the server's last connections to the platform.
  * The plan's commands a second (counted on the cache in the same per-second counter as the HTTP
    API's, so the two share one budget; over it, the proxy stops reading from the project's
    connections; a batch bigger than a second's worth is let through only as fast as the limit:
    what it is over is charged to the seconds after it).
  * The memory quota between the meter's passes (TM-CACHE-6): what each command can add is counted
    (in `_cp:wr:<project>`, shared with the HTTP API) before it is forwarded, and a command that
    would take the project past its quota is answered with an error in its place. One value, and one
    command, at most the plan's request size. Commands whose cost depends on their arguments
    (SETRANGE/SETBIT/BITFIELD: the size they make; COPY, SUNIONSTORE and the other stores: their
    sources' size; XREADGROUP: the entries it can add to a pending list; the set and sorted-set
    algebra: each key once, at most 64) are held until complete (64 KB at most), checked
    (commands.py, the same rules as the HTTP API) and then forwarded or refused.

A refused command is replaced, in its place in the stream, by a command the server answers with an
error that says why (`ERR unknown command 'strata-cache: ...'`), so the replies stay in order and a
transaction around it aborts. A protocol violation (an inline command, a value over the plan's
size, a second sign-in) closes the connection.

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
import re
import logging
import os
import signal
import ssl
import time
from urllib.parse import urlsplit

from . import commands as C

log = logging.getLogger("control_plane.strata.cache.proxy")

FIRST_TIMEOUT_S = 10
MAX_FIRST_BYTES = 4096
MAX_HEADER = 64           # bytes in a RESP header line (`*<n>`/`$<n>`)
MAX_NAME = 64             # a command's name, as far as the proxy keeps it
HOLD_MAX = 64 * 1024      # a command held until it is complete (keys and small arguments only)
FLUSH_EVERY_S = 0.1
REFRESH_EVERY_S = 1.0     # a project's memory figures, re-read while it has connections
MAX_UPSTREAM = 3000       # CP_STRATA_CACHE_PROXY_MAX_UPSTREAM's default (deploy/aws/cache.py: maxclients 4000)
DEFAULT_MAX_VALUE = 1024 ** 2
REFUSED = b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"
FULL = "the project's cache is full: reads and deletes still work"
# Held until complete, then checked (commands.py): sized, de-duplicated, or both.
HOLD = C.HEAVY | C.AMPLIFYING | frozenset({"setrange", "setbit", "bitfield"})


# The header lines exactly as the server reads them (it takes digits up to a CR, then skips two
# bytes): anything else is refused here, so both always frame a command the same way.
ARRAY = re.compile(rb"\*(-?[0-9]{1,10})\r\n")
BULK = re.compile(rb"\$([0-9]{1,10})\r\n")


class ProtocolError(Exception):
    pass


# ---- RESP, as much as the proxy needs -------------------------------------------------------------------

def parse_first(buf: bytes) -> tuple[list[bytes], int] | None:
    """One complete command at the start of buf: (args, bytes used); None while incomplete."""
    if not buf:
        return None
    if buf[:1] != b"*":
        raise ProtocolError("inline commands aren't accepted: send the Redis protocol's arrays (RESP)")
    end = buf.find(b"\n")
    if end < 0:
        if len(buf) > MAX_HEADER:
            raise ProtocolError("bad array header")
        return None
    m = ARRAY.fullmatch(buf[:end + 1])
    if m is None:
        raise ProtocolError("bad array header")
    n = int(m.group(1))
    if n < 1 or n > 16:
        raise ProtocolError("unexpected first command")
    pos, args = end + 1, []
    for _ in range(n):
        end = buf.find(b"\n", pos)
        if end < 0:
            if len(buf) - pos > MAX_HEADER:
                raise ProtocolError("bad bulk header")
            return None
        m = BULK.fullmatch(buf[pos:end + 1])
        if m is None:
            raise ProtocolError("bad bulk header")
        ln = int(m.group(1))
        if ln > MAX_FIRST_BYTES:
            raise ProtocolError("bad bulk length")
        start = end + 1
        if len(buf) < start + ln + 2:
            return None
        if buf[start + ln:start + ln + 2] != b"\r\n":
            raise ProtocolError("bad bulk")
        args.append(buf[start:start + ln])
        pos = start + ln + 2
    return args, pos


def credentials(args: list[bytes]) -> tuple[str, str] | None:
    """(user, password) of a sign-in command, or None if it isn't one the proxy accepts:
    AUTH <user> <password>, or HELLO <protover> [AUTH <user> <password>] [SETNAME <name>] read the
    way the server reads it, with exactly one AUTH clause (the server signs in with the last one, so
    two could make the proxy judge one user and the server sign in another)."""
    if not args:
        return None
    name = args[0].lower()
    if name == b"auth" and len(args) == 3:
        return args[1].decode("utf-8", "replace"), args[2].decode("utf-8", "replace")
    if name != b"hello" or len(args) < 2:
        return None
    found, j = [], 2
    while j < len(args):
        opt, more = args[j].lower(), len(args) - 1 - j
        if opt == b"auth" and more >= 2:
            found.append((args[j + 1], args[j + 2]))
            j += 3
        elif opt == b"setname" and more >= 1:
            j += 2
        else:
            return None  # the server refuses it too ("Syntax error in HELLO option")
    if len(found) != 1:
        return None
    return found[0][0].decode("utf-8", "replace"), found[0][1].decode("utf-8", "replace")


def refusal(why: str) -> bytes:
    """A command the server answers with an error naming why: it takes a refused command's place,
    so every reply stays where the client expects it (and a MULTI around it aborts)."""
    text = "strata-cache: " + "".join(ch if 32 <= ord(ch) < 127 else " " for ch in why)
    return _pack([text[:120]])


class Held:
    """A command kept back until it was complete, for its arguments to be checked."""
    __slots__ = ("raw", "argv")

    def __init__(self, raw: bytes, argv: list[bytes]):
        self.raw, self.argv = raw, argv


class Commands:
    """The client's stream, parsed incrementally (never holding a value): names each command (so a
    later AUTH or HELLO is caught and the rate counted), and, with a policy, decides at each
    command's name whether it streams through, is held until complete (HOLD) or is refused, and
    charges what streamed commands can add as their arguments' headers arrive. What may be
    forwarded collects in segments(): bytes, or Held commands to check first."""

    def __init__(self, policy: Policy | None = None):
        self.policy = policy
        self.state = "start"
        self.line = bytearray()
        self.args_left = 0
        self.argi = 0
        self.remaining = 0
        self.arglen = 0
        self.size = 0
        self.mode = "stream"
        self.why: str | None = None
        self.name = bytearray()
        self.cmd = bytearray()   # the command's bytes kept back: its header and name, or all of it (held)
        self.arg = bytearray()
        self.args: list[bytes] = []
        self.out: list = []

    def segments(self) -> list:
        out, self.out = self.out, []
        return out

    def _emit(self, b) -> None:
        if not b:
            return
        if self.out and isinstance(self.out[-1], bytearray):
            self.out[-1] += b
        else:
            self.out.append(bytearray(b))

    def _route(self, b) -> None:
        """Bytes of the current command, past its name: forwarded, kept or dropped by its mode."""
        if self.mode == "stream":
            self._emit(b)
        elif self.mode == "hold":
            self.cmd += b
            if len(self.cmd) > HOLD_MAX:
                self.mode, self.why = "drop", "this command is too long to check over TLS: split it"
                self.cmd.clear()
                self.args.clear()

    def feed(self, data: bytes) -> list[bytes]:
        names: list[bytes] = []
        i, n = 0, len(data)
        pol = self.policy
        while i < n:
            st = self.state
            if st in ("start", "bulkhdr"):
                j = data.find(b"\n", i)
                chunk = data[i:] if j < 0 else data[i:j + 1]
                self.line += chunk
                if st == "start" and self.line[:1] not in (b"", b"*"):
                    raise ProtocolError("inline commands aren't accepted: send the Redis protocol's arrays (RESP)")
                if len(self.line) > MAX_HEADER:
                    raise ProtocolError("line too long")
                if j < 0:
                    return names
                i = j + 1
                raw = bytes(self.line)
                self.line.clear()
                if st == "start":
                    m = ARRAY.fullmatch(raw)
                    if m is None:
                        raise ProtocolError("bad array header")
                    self.args_left = int(m.group(1))
                    if self.args_left <= 0:
                        self._emit(raw)  # an empty array: nothing runs
                        continue
                    self.argi, self.size, self.mode, self.why = 0, len(raw), "pending", None
                    self.name.clear()
                    self.cmd[:] = raw
                    self.args.clear()
                    self.state = "bulkhdr"
                    continue
                # bulkhdr
                m = BULK.fullmatch(raw)
                if m is None:
                    raise ProtocolError("bad bulk header")
                ln = int(m.group(1))
                self.size += len(raw) + ln + 2
                if pol is not None and (ln > pol.max_value or self.size > pol.max_command):
                    raise ProtocolError(f"a command or value over this plan's {pol.max_value:,} bytes")
                if self.argi == 0:
                    self.cmd += raw
                else:
                    self._route(raw)
                    if pol is not None and self.mode == "stream":
                        pol.charge(ln)
                self.remaining, self.arglen = ln + 2, ln
                self.arg.clear()
                self.state = "bulkbody"
            else:  # bulkbody
                take = min(self.remaining, n - i)
                part = data[i:i + take]
                i += take
                self.remaining -= take
                if self.argi == 0:
                    self.cmd += part
                    if len(self.name) < MAX_NAME + 2:
                        self.name += part[:MAX_NAME + 2 - len(self.name)]
                else:
                    if self.mode == "hold":
                        self.arg += part
                    self._route(part)
                if self.remaining:
                    continue
                if self.argi == 0:
                    raw_name = bytes(self.name[:self.arglen]) if self.arglen <= MAX_NAME else b"?"
                    name = raw_name.lower()
                    names.append(name)
                    self._begin(raw_name, name)
                elif self.mode == "hold":
                    self.args.append(bytes(self.arg[:-2]))
                self.argi += 1
                self.args_left -= 1
                if self.args_left > 0:
                    self.state = "bulkhdr"
                    continue
                self.state = "start"
                if self.mode == "hold":
                    self.out.append(Held(bytes(self.cmd), self.args[:]))
                elif self.mode == "drop" and self.why:
                    self._emit(refusal(self.why))
                self.cmd.clear()
                self.args.clear()
        return names

    def _begin(self, raw_name: bytes, name: bytes) -> None:
        """The command's name is known: stream it, hold it, or drop it."""
        if name in (b"auth", b"hello"):
            self.mode, self.why = "drop", None  # the caller closes the connection
        elif self.policy is None:
            self.mode = "stream"
        else:
            self.mode, self.why = self.policy.begin(name.decode("latin-1"), self.args_left - 1)
        if self.mode == "stream":
            self._emit(self.cmd)
            self.cmd.clear()
        elif self.mode == "hold":
            self.args.append(raw_name)
        else:
            self.cmd.clear()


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

    async def call(self, *argv):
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
                    # asyncio.timeout, not wait_for: on Python 3.11 wait_for can swallow a
                    # cancellation that arrives as the read completes.
                    async with asyncio.timeout(5):
                        return await _read_reply(r)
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
    """Commands a second per project, shared with the HTTP API through `_cp:ops:<project>:<second>`,
    and commands for usage (`_cp:opsm:<project>`, read and reset by the control plane's meter).

    A batch within what is left of this second's limit goes at once. A bigger one goes when there is
    room, charged to this second up to the limit; what it is over is carried into the following
    seconds, a limit's worth each, and nothing more of the project's goes until it is paid off."""

    def __init__(self, up: Upstream | None):
        self.up = up
        self.pending: dict[str, int] = {}
        self.used: dict[str, int] = {}               # for usage: commands since the last flush
        self.seen: dict[str, tuple[int, int]] = {}  # project -> (second, total on the cache)
        self.limit: dict[str, int] = {}
        self.carry: dict[str, int] = {}
        self.rolled: dict[str, int] = {}
        self.then = None  # what else each flush does (the proxy's memory counts)

    def _roll(self, pid: str, sec: int, limit: int) -> None:
        if self.rolled.get(pid, sec) < sec and self.carry.get(pid):
            take = min(self.carry[pid], limit)
            self.carry[pid] -= take
            self.pending[pid] = self.pending.get(pid, 0) + take
        self.rolled[pid] = sec

    async def take(self, pid: str, n: int, limit: int) -> None:
        self.limit[pid] = limit
        self.used[pid] = self.used.get(pid, 0) + n
        limit = max(1, limit)
        while True:
            sec = int(time.time())
            self._roll(pid, sec, limit)
            known_sec, total = self.seen.get(pid, (sec, 0))
            total = total if known_sec == sec else 0
            used = total + self.pending.get(pid, 0)
            if not self.carry.get(pid):
                if used + n <= limit:
                    self.pending[pid] = self.pending.get(pid, 0) + n
                    return
                if n > limit and used < limit:
                    self.pending[pid] = self.pending.get(pid, 0) + (limit - used)
                    self.carry[pid] = n - (limit - used)
                    return
            await asyncio.sleep(max(0.01, sec + 1 - time.time()))

    async def flush(self) -> None:
        batch, self.pending = self.pending, {}
        usage, self.used = self.used, {}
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
        for pid, n in usage.items():
            try:
                await self.up.call("INCRBY", f"_cp:opsm:{pid}", str(n))
            except (OSError, ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                log.warning("cache proxy: counting commands for usage failed")

    async def flush_forever(self) -> None:
        while True:
            await asyncio.sleep(FLUSH_EVERY_S)
            await self.flush()
            if self.then is not None:
                await self.then()


class Quota:
    """The memory quota between the control plane's meter passes, as the HTTP API keeps it: the
    meter's last reading (`used`, in the proxy entry) plus what was let in since (`_cp:wr:<project>`,
    which the HTTP API and every replica add to). What this replica lets in is added locally at once
    and to the shared counter at the next flush, or before going on once it is more than a slice of
    the quota, so replicas can't together run far past it."""

    def __init__(self, up: Upstream | None):
        self.up = up
        self.p: dict[str, dict] = {}

    def set(self, pid: str, memory: int, used: int) -> None:
        st = self.p.setdefault(pid, {"shared": 0, "unflushed": 0, "at": 0.0})
        st.update(memory=int(memory), used=int(used))

    def room(self, pid: str) -> int:
        st = self.p.get(pid)
        if st is None:
            return 0
        return st["memory"] - st["used"] - st["shared"] - st["unflushed"]

    def charge(self, pid: str, n: int) -> None:
        self.p[pid]["unflushed"] += int(n)

    def admit(self, pid: str, n: int) -> bool:
        """Charge n if it fits; refuse (charging nothing) if it doesn't."""
        if self.room(pid) < n:
            return False
        self.charge(pid, n)
        return True

    def slice(self, pid: str) -> int:
        return max(256 * 1024, self.p[pid]["memory"] // 16)

    async def settle(self, pid: str) -> None:
        st = self.p.get(pid)
        if st is not None and st["unflushed"] > self.slice(pid):
            await self.flush(pid)

    async def flush(self, pid: str) -> None:
        st = self.p.get(pid)
        if st is None or self.up is None:
            return
        n = st["unflushed"]
        st["unflushed"] = 0
        try:
            total = await self.up.call("INCRBY", f"_cp:wr:{pid}", str(n))
            got = await self.up.call("HMGET", f"_cp:proxy:user:{pid}", "used", "memory")
        except (OSError, ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            st["unflushed"] += n  # counted again next time: never forgotten
            log.warning("cache proxy: counting memory failed")
            return
        if isinstance(total, int):
            st["shared"] = total
        if isinstance(got, list) and len(got) == 2 and all(isinstance(x, bytes) and x.isdigit() for x in got):
            st["used"], st["memory"] = int(got[0]), int(got[1])
        st["at"] = time.monotonic()

    async def flush_all(self, active) -> None:
        now = time.monotonic()
        for pid, st in list(self.p.items()):
            if st["unflushed"] > 0 or (pid in active and now - st["at"] > REFRESH_EVERY_S):
                await self.flush(pid)
            elif pid not in active and not st["unflushed"]:
                self.p.pop(pid, None)


class Policy:
    """One connection's per-command checks (commands.py's, the HTTP API's own)."""

    def __init__(self, proxy: Proxy, pid: str, entry: dict):
        self.proxy, self.pid = proxy, pid
        self.max_value = int(entry.get("max_value") or DEFAULT_MAX_VALUE)
        self.max_command = self.max_value + 64 * 1024  # the value, its key and the command around them
        self.prefix = f"p:{pid}:".encode()
        self.grows = False

    @property
    def quota(self) -> Quota:
        return self.proxy.quota

    def begin(self, name: str, nargs: int) -> tuple[str, str | None]:
        self.grows = False
        if name in HOLD:
            return "hold", None
        keys = nargs // 2 if name in ("mset", "msetnx") else nargs
        if name in C.CHEAP_MULTI and keys > C.MAX_KEYS_CHEAP:
            return "drop", f"at most {C.MAX_KEYS_CHEAP:,} keys in one {name.upper()}"
        if C.growing(name):
            if self.quota.room(self.pid) <= 0:
                return "drop", FULL
            self.grows = True
            if name == "pfadd":
                self.quota.charge(self.pid, C.HLL_BYTES)
        return "stream", None

    def charge(self, n: int) -> None:
        """An argument of a streamed command that can add memory: charged before it is forwarded. A
        command that runs past the quota half-way can't be answered in its place any more: the
        connection closes (and the server drops the incomplete command)."""
        if not self.grows:
            return
        self.quota.charge(self.pid, n + C.OVERHEAD)
        if self.quota.room(self.pid) < 0:
            raise ProtocolError(FULL)

    async def decide(self, held: Held) -> str | None:
        """None: forward it. Otherwise why not (the client gets it as the command's error)."""
        argv = held.argv
        try:
            C.check_keys(argv, http=False)
            if not C.growing(C.name_of(argv)):
                return None
            need = C.sources(argv)
            if need and not all(k.startswith(self.prefix) for k, _ in need):
                return None  # another project's key: the server refuses the command (NOPERM) itself
            sizes = await self._sizes(need) if need else {}
            if sizes is None:
                return "the cache couldn't size this command just now: retry"
            g = C.growth(argv, self.max_value, sizes)
        except C.Refused as exc:
            return str(exc)
        return None if self.quota.admit(self.pid, g) else FULL

    async def _sizes(self, need) -> dict | None:
        out: dict = {}
        try:
            for key, kind in need:
                if kind == "entries":
                    n = await self.proxy.up.call("XLEN", key)
                    if isinstance(n, ProtocolError) and "WRONGTYPE" not in str(n):
                        return None
                    out[(key, "entries")] = n if isinstance(n, int) else 0
                    continue
                n = await self.proxy.up.call("MEMORY", "USAGE", key, "SAMPLES", "0")
                enc = await self.proxy.up.call("OBJECT", "ENCODING", key) if isinstance(n, int) else None
                if isinstance(n, ProtocolError) or isinstance(enc, ProtocolError):
                    return None  # not allowed (an older cp-proxy rule): fail closed
                out[(key, "bytes")] = n if isinstance(n, int) else 0  # nil: no such key
                out[(key, "encoding")] = enc.decode() if isinstance(enc, bytes) else ""
        except (OSError, ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            return None
        return out


class Proxy:
    def __init__(self, up: Upstream, replicas: int = 1, max_upstream: int | None = None):
        self.up = up
        self.replicas = max(1, replicas)
        total = max_upstream if max_upstream is not None else int(
            os.environ.get("CP_STRATA_CACHE_PROXY_MAX_UPSTREAM", "") or MAX_UPSTREAM)
        self.max_upstream = max(1, total // self.replicas)   # this replica's share
        self.meter = Meter(up)
        self.quota = Quota(up)
        self.meter.then = self._flush_quota
        self.conns: dict[str, int] = {}
        self.upstream = 0

    async def lookup(self, user: str) -> dict | None:
        from .acl import PROJECT_ID

        if not PROJECT_ID.match(user):
            return None  # never the platform's users, nor anything but a project's
        reply = await self.up.call("HGETALL", f"_cp:proxy:user:{user}")
        if not isinstance(reply, list) or not reply:
            return None
        h = {reply[i].decode(): reply[i + 1].decode() for i in range(0, len(reply) - 1, 2)}
        try:
            return {"project": h["project"], "on": h.get("on") == "1", "cidrs": json.loads(h.get("cidrs") or "[]"),
                    "connections": int(h.get("connections") or 0), "ops_per_s": int(h.get("ops_per_s") or 0),
                    # No memory figure (an entry an older control plane wrote): nothing may grow.
                    "memory": int(h.get("memory") or 0), "used": int(h.get("used") or 0),
                    "max_value": int(h.get("max_value") or DEFAULT_MAX_VALUE)}
        except (KeyError, ValueError):
            return None

    async def _flush_quota(self) -> None:
        await self.quota.flush_all({p for p, n in self.conns.items() if n})

    async def handle(self, cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        peer = cw.get_extra_info("peername") or ("?", 0)
        addr = str(peer[0])
        pid = None
        uw = None
        counted = False
        try:
            buf = b""
            first = None
            deadline = time.monotonic() + FIRST_TIMEOUT_S
            while first is None:
                left = deadline - time.monotonic()
                if left <= 0 or len(buf) > MAX_FIRST_BYTES:
                    raise ProtocolError("no sign-in")
                async with asyncio.timeout(left):   # see Upstream.call: never wait_for here
                    chunk = await cr.read(1024)
                if not chunk:
                    return
                buf += chunk
                first = parse_first(buf)
            first_cmd, used = first
            creds = credentials(first_cmd)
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
            cap = max(1, -(-entry["connections"] // self.replicas))
            if self.upstream >= self.max_upstream:
                cw.write(b"-ERR max number of clients reached\r\n")
                log.warning("cache proxy: refused %s for %s: every upstream connection is in use (%d)", addr,
                            entry["project"], self.max_upstream)
                return
            if self.conns.get(entry["project"], 0) >= cap:
                cw.write(b"-ERR max number of clients reached for this project\r\n")
                log.info("cache proxy: refused %s for %s: connection limit (%d)", addr, entry["project"], cap)
                return
            pid = entry["project"]
            self.conns[pid] = self.conns.get(pid, 0) + 1
            self.upstream += 1
            counted = True
            if pid not in self.quota.p:
                self.quota.set(pid, entry["memory"], entry["used"])
            ur, uw = await self.up.open()
            uw.write(buf[:used])
            await uw.drain()
            log.info("cache proxy: %s connected from %s", pid, addr)
            await self._pipe(pid, entry, cr, cw, ur, uw, buf[used:])
        except ProtocolError as exc:
            log.info("cache proxy: closed %s: %s", addr, exc)
            try:
                cw.write(b"-ERR Strata Cache: " + str(exc).encode("ascii", "replace")[:200] + b"\r\n")
            except (OSError, RuntimeError):
                pass
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            if counted:
                self.conns[pid] = max(0, self.conns.get(pid, 1) - 1)
                self.upstream = max(0, self.upstream - 1)
            for w in (cw, uw):
                if w is not None:
                    try:
                        await w.drain()
                    except (OSError, ConnectionError):
                        pass
                    w.close()

    async def _pipe(self, pid, entry, cr, cw, ur, uw, rest: bytes) -> None:
        policy = Policy(self, pid, entry)
        cmds = Commands(policy)
        limit = entry["ops_per_s"]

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
                for seg in cmds.segments():
                    if isinstance(seg, Held):
                        why = await policy.decide(seg)
                        uw.write(seg.raw if why is None else refusal(why))
                    else:
                        uw.write(seg)
                await self.quota.settle(pid)
                await uw.drain()

        async def down():
            while True:
                data = await ur.read(65536)
                if not data:
                    break
                cw.write(data)
                await cw.drain()

        tasks = [asyncio.ensure_future(up()), asyncio.ensure_future(down())]
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            # Also when this connection is cancelled: neither direction may outlive it.
            for t in tasks:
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
    proxy = Proxy(Upstream(url, password), int(env.get("CP_STRATA_CACHE_PROXY_REPLICAS", "1") or 1),
                  int(env.get("CP_STRATA_CACHE_PROXY_MAX_UPSTREAM", "") or MAX_UPSTREAM))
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
