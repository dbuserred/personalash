"""The connection to the customer cache: a Valkey cluster of its own, never the platform's internal
Valkey (CP_VALKEY_URL, control_plane/shared.py, which holds the API's limits and caches).

    CP_STRATA_CACHE_URL       redis://cache.cp.svc:6379/0 (rediss:// for TLS); no password in it
    CP_STRATA_CACHE_PASSWORD  the `cp-admin` ACL user's password (cp-secrets / Secrets Manager)

Two pools. The admin pool signs in as `cp-admin` (ACL changes, the meter, SCAN under a project's
prefix, deleting a project's keys, the platform's counters). The user pool's connections sign in as
a project's own ACL user for each request (AUTH, and its answer read, before anything else is sent:
a failed AUTH never lets the request's commands run as whoever the connection was before; such a
connection is closed). So the server itself enforces each project's key pattern and command
allow-list on the HTTP API too.

Without CP_STRATA_CACHE_URL (local development, the tests that don't set CP_TEST_CACHE_URL) an
in-process stand-in (Fake) answers: the commands the dashboard and the tests use, with the ACL
user, key-pattern and allow-list checks done the same way. It is not a Redis: unknown commands say
so. Passwords are never logged; errors carry the server's message (which never includes one).
"""
from __future__ import annotations

import fnmatch
import hashlib
import re
import threading
import time

from . import acl
from .commands import Refused, key_positions, name_of


class CommandError(Exception):
    """The server's error reply to one command (NOPERM, WRONGTYPE, OOM...)."""


class Unreachable(Exception):
    """The cache didn't answer. The message is the error's type only."""


class AuthFailed(Exception):
    """The project's ACL user wouldn't sign in (off, missing, or another password)."""


class ReplyTooLarge(Exception):
    """The replies to one request ran past what one response may hold (TM-CACHE-6): reading stopped
    there, and the connection was closed. The commands themselves ran."""


def _budgeted_parser():
    """valkey-py's RESP2 parser (valkey==6.2.0, pinned), counting what it reads against a budget
    set per request: a reply past it is never read into memory (a 1,000-command pipeline of GETs of an
    8 MB value would otherwise be 8 GB in the API process)."""
    from valkey._parsers.resp2 import _RESP2Parser
    from valkey.exceptions import ConnectionError as VConnectionError, InvalidResponse
    from valkey._parsers.socket import SERVER_CLOSED_CONNECTION_ERROR

    class Budgeted(_RESP2Parser):
        budget = None

        def _spend(self, n: int) -> None:
            if self.budget is not None:
                self.budget -= n
                if self.budget < 0:
                    raise ReplyTooLarge("the replies are larger than one response may hold")

        def _read_response(self, disable_decoding=False):
            raw = self._buffer.readline()
            if not raw:
                raise VConnectionError(SERVER_CLOSED_CONNECTION_ERROR)
            byte, response = raw[:1], raw[1:]
            self._spend(len(raw) + 16)
            if byte == b"-":
                error = self.parse_error(response.decode("utf-8", errors="replace"))
                if isinstance(error, VConnectionError):
                    raise error
                return error
            if byte == b"+":
                pass
            elif byte == b":":
                return int(response)
            elif byte == b"$" and response == b"-1":
                return None
            elif byte == b"$":
                self._spend(int(response))
                response = self._buffer.read(int(response))
            elif byte == b"*" and response == b"-1":
                return None
            elif byte == b"*":
                self._spend(8 * int(response))
                response = [self._read_response(disable_decoding=disable_decoding) for _ in range(int(response))]
            else:
                raise InvalidResponse(f"Protocol Error: {raw[:20]!r}")
            if disable_decoding is False:
                response = self.encoder.decode(response)
            return response

    return Budgeted


def reply_size(v) -> int:
    """About what a reply takes on the wire (the stand-in's, which has no wire)."""
    if isinstance(v, (bytes, bytearray, str)):
        return len(v) + 16
    if isinstance(v, (list, tuple)):
        return 16 + sum(8 + reply_size(x) for x in v)
    if isinstance(v, dict):
        return 16 + sum(reply_size(k) + reply_size(x) for k, x in v.items())
    return 16


# valkey-py takes the error code off the server's reply (NOPERM, ERR...) and turns it into the
# exception's class; the HTTP API answers with the server's own text (Upstash's format), so it goes back.
_CODES = {"NoPermissionError": "NOPERM", "OutOfMemoryError": "OOM", "ExecAbortError": "EXECABORT",
          "BusyLoadingError": "LOADING", "NoScriptError": "NOSCRIPT", "ReadOnlyError": "READONLY"}


def error_text(exc: Exception) -> str:
    msg = str(exc)
    code = _CODES.get(type(exc).__name__)
    if code:
        return msg if msg.startswith(code) else f"{code} {msg}"
    if type(exc).__name__ == "ResponseError" and not re.match(r"[A-Z]{3,}\b", msg):
        return "ERR " + msg
    return msg


# ---- the real thing -----------------------------------------------------------------------------------

class Valkey:
    real = True

    def __init__(self, url: str, password: str, *, timeout_s: float = 2.0, max_connections: int = 64):
        import valkey

        self._mod = valkey
        common = dict(socket_connect_timeout=1.0, socket_timeout=timeout_s, max_connections=max_connections,
                      lib_name=None, lib_version=None)
        if url.lower().startswith(("rediss://", "valkeys://")):
            import ssl

            common.update(ssl_cert_reqs="required", ssl_check_hostname=True, ssl_min_version=ssl.TLSVersion.TLSv1_2)
        self.admin_pool = valkey.ConnectionPool.from_url(url, username=acl.ADMIN_USER, password=password,
                                                         health_check_interval=30, **common)
        # No credentials of its own and no health check: until a request's AUTH, a connection here is
        # the server's `default` user, which is off.
        self.user_pool = valkey.ConnectionPool.from_url(url, health_check_interval=0, parser_class=_budgeted_parser(),
                                                        **common)
        self.client = valkey.Valkey(connection_pool=self.admin_pool)
        # The server's replies as they are (SCAN's cursor as bytes, HGETALL as a flat list), like
        # the user pool's and the stand-in's: valkey-py's per-command reshaping would leak into the
        # HTTP API's answers (Upstash returns SCAN's cursor as a string).
        self.client.response_callbacks = {}

    def _err(self, exc: Exception) -> Exception:
        if isinstance(exc, self._mod.exceptions.ResponseError):
            return CommandError(error_text(exc))
        return Unreachable(type(exc).__name__)

    def admin(self, *argv):
        try:
            return self.client.execute_command(*argv)
        except Exception as exc:  # noqa: BLE001
            raise self._err(exc) from None

    def admin_many(self, cmds: list[list]) -> list:
        try:
            pipe = self.client.pipeline(transaction=False)
            for c in cmds:
                pipe.execute_command(*c)
            res = pipe.execute(raise_on_error=False)
        except Exception as exc:  # noqa: BLE001
            raise self._err(exc) from None
        return [CommandError(error_text(r)) if isinstance(r, Exception) else r for r in res]

    def as_user(self, user: str, password: str, cmds: list[list], *, transaction: bool = False,
                max_reply_bytes: int | None = None) -> list:
        """The commands, signed in as the project's user; their replies in order. ReplyTooLarge
        when they add up to more than max_reply_bytes (the rest is never read)."""
        mod = self._mod
        try:
            conn = self.user_pool.get_connection("_")
        except Exception as exc:  # noqa: BLE001
            raise Unreachable(type(exc).__name__) from None
        clean = False
        try:
            try:
                conn.send_command("AUTH", user, password)
                conn.read_response()
            except (mod.exceptions.AuthenticationError, mod.exceptions.ResponseError):
                raise AuthFailed("the project's cache user didn't sign in") from None
            send = [("MULTI",)] + [tuple(c) for c in cmds] + [("EXEC",)] if transaction else [tuple(c) for c in cmds]
            conn.send_packed_command(conn.pack_commands(send))
            out = []
            parser = getattr(conn, "_parser", None)
            if parser is not None and hasattr(parser, "budget"):
                parser.budget = max_reply_bytes
            try:
                for _ in send:
                    try:
                        out.append(conn.read_response())
                    except mod.exceptions.ResponseError as exc:
                        out.append(CommandError(error_text(exc)))
            except mod.exceptions.ConnectionError:
                # Closed by the server half-way through the replies while it still answers: its limit
                # on a client's unread replies (64 MB, deploy/aws/cache.py), so more than any response
                # may hold anyway.
                if max_reply_bytes is not None and self._alive():
                    raise ReplyTooLarge("the replies are larger than one connection may hold") from None
                raise
            finally:
                if parser is not None and hasattr(parser, "budget"):
                    parser.budget = None
            if transaction:
                queued, last = out[1:-1], out[-1]
                if isinstance(last, CommandError):  # EXECABORT: a command was refused while queued
                    why = next((q for q in queued if isinstance(q, CommandError)), last)
                    out = [why] * len(cmds)
                else:
                    out = [CommandError(error_text(r)) if isinstance(r, Exception) else r for r in (last or [])]
            clean = True
            return out
        except (AuthFailed, CommandError, ReplyTooLarge):
            raise
        except Exception as exc:  # noqa: BLE001
            raise Unreachable(type(exc).__name__) from None
        finally:
            if not clean:
                conn.disconnect()  # never handed on in an unknown state (signed in as someone, mid-MULTI)
            self.user_pool.release(conn)

    def _alive(self) -> bool:
        try:
            self.client.execute_command("PING")
            return True
        except Exception:  # noqa: BLE001
            return False

    def close(self) -> None:
        for p in (self.admin_pool, self.user_pool):
            try:
                p.disconnect()
            except Exception:  # noqa: BLE001
                pass


# ---- the in-process stand-in ----------------------------------------------------------------------------

def _b(v) -> bytes:
    if isinstance(v, bytes):
        return v
    return str(v).encode()


class Fake:
    """An in-process Valkey stand-in for development and tests (one per platform)."""
    real = False

    def __init__(self, admin_password: str = ""):
        self.lock = threading.RLock()
        self.data: dict[bytes, tuple[str, object, float | None]] = {}   # key -> (type, value, expires at)
        self.users: dict[str, dict] = {acl.ADMIN_USER: {"on": True, "hashes": {hashlib.sha256(_b(admin_password))
                                                                               .hexdigest()},
                                                        "keys": ["*"], "cmds": None}}
        self.killed: list[str] = []          # CLIENT KILL USER, for tests
        self.published: list[tuple[bytes, bytes]] = []

    # -- plumbing
    def admin(self, *argv):
        r = self._run(acl.ADMIN_USER, [list(argv)])[0]
        if isinstance(r, CommandError):
            raise r
        return r

    def admin_many(self, cmds: list[list]) -> list:
        return self._run(acl.ADMIN_USER, cmds)

    def as_user(self, user: str, password: str, cmds: list[list], *, transaction: bool = False,
                max_reply_bytes: int | None = None) -> list:
        with self.lock:
            u = self.users.get(user)
            if not u or not u["on"] or hashlib.sha256(_b(password)).hexdigest() not in u["hashes"]:
                raise AuthFailed("the project's cache user didn't sign in")
            if transaction:
                errs = [self._denied(u, [_b(a) for a in c]) for c in cmds]
                if any(errs):
                    first = next(e for e in errs if e)
                    return [CommandError("EXECABORT Transaction discarded because of previous errors: " + str(first))
                            ] * len(cmds)
            out = self._run(user, cmds)
            if max_reply_bytes is not None and sum(reply_size(r) for r in out) > max_reply_bytes:
                raise ReplyTooLarge("the replies are larger than one response may hold")
            return out

    def close(self) -> None:
        pass

    def _denied(self, u: dict, argv: list[bytes]) -> CommandError | None:
        if u["cmds"] is None:
            return None
        sargv = [a.decode("utf-8", "replace") for a in argv]
        name = name_of(sargv)
        for sel in u.get("selectors", []):  # a selector allows its commands on its keys only
            if name in sel["cmds"] and not self._denied(dict(sel, selectors=[]), argv):
                return None
        if name not in u["cmds"] and name.split("|")[0] not in u["cmds"]:
            return CommandError(f"NOPERM User {u.get('name', '?')} has no permissions to run the '{name}' command")
        try:
            pos = key_positions(sargv)
        except Refused:
            pos = []
        for i in pos:
            if not any(fnmatch.fnmatchcase(sargv[i], p) for p in u["keys"]):
                return CommandError("NOPERM No permissions to access a key")
        if name in ("publish", "spublish") and len(sargv) > 1:
            if not any(fnmatch.fnmatchcase(sargv[1], p) for p in u.get("channels", [])):
                return CommandError("NOPERM No permissions to access a channel")
        return None

    def _run(self, user: str, cmds: list[list]) -> list:
        out = []
        with self.lock:
            u = dict(self.users.get(user) or {}, name=user)
            for c in cmds:
                argv = [_b(a) for a in c]
                err = self._denied(u, argv) if u.get("cmds") is not None else None
                if err:
                    out.append(err)
                    continue
                try:
                    out.append(self._do(argv))
                except CommandError as exc:
                    out.append(exc)
        return out

    def _live(self, k: bytes):
        v = self.data.get(k)
        if v is None:
            return None
        if v[2] is not None and v[2] <= time.monotonic():
            del self.data[k]
            return None
        return v

    def _get(self, k: bytes, typ: str):
        v = self._live(k)
        if v is None:
            return None
        if v[0] != typ:
            raise CommandError("WRONGTYPE Operation against a key holding the wrong kind of value")
        return v[1]

    def _put(self, k: bytes, typ: str, val, keep_ttl: bool = True):
        old = self._live(k)
        self.data[k] = (typ, val, old[2] if (old and keep_ttl) else None)

    def _do(self, a: list[bytes]):  # noqa: C901 - one dispatch table, read top to bottom
        n = a[0].decode().lower()
        args = a[1:]
        if n == "ping":
            return b"PONG" if not args else args[0]
        if n == "echo":
            return args[0]
        if n == "time":
            t = time.time()
            return [str(int(t)).encode(), str(int((t % 1) * 1e6)).encode()]
        if n == "acl":
            return self._acl(args)
        if n == "client" and args and args[0].lower() == b"kill":
            self.killed.append(args[-1].decode())
            return 0
        if n == "get":
            return self._get(args[0], "string")
        if n == "set":
            opts = [x.lower() for x in args[2:]]
            exists = self._live(args[0]) is not None
            if (b"nx" in opts and exists) or (b"xx" in opts and not exists):
                return None
            ttl = None
            for i, o in enumerate(opts):
                if o in (b"ex", b"px") and i + 1 < len(opts):
                    ttl = float(args[2 + i + 1]) / (1 if o == b"ex" else 1000)
            self.data[args[0]] = ("string", args[1], time.monotonic() + ttl if ttl else None)
            return b"OK"
        if n in ("setex", "psetex"):
            self.data[args[0]] = ("string", args[2], time.monotonic() + float(args[1]) / (1 if n == "setex" else 1000))
            return b"OK"
        if n == "getdel":
            v = self._get(args[0], "string")
            self.data.pop(args[0], None)
            return v
        if n == "mget":
            return [v[1] if (v := self._live(k)) is not None and v[0] == "string" else None for k in args]
        if n == "mset":
            for i in range(0, len(args), 2):
                self.data[args[i]] = ("string", args[i + 1], None)
            return b"OK"
        if n in ("incr", "incrby", "decr", "decrby"):
            by = int(args[1]) if len(args) > 1 else 1
            by = -by if n.startswith("decr") else by
            cur = self._get(args[0], "string")
            try:
                v = int(cur or b"0") + by
            except ValueError:
                raise CommandError("ERR value is not an integer or out of range") from None
            self._put(args[0], "string", str(v).encode())
            return v
        if n == "append":
            v = (self._get(args[0], "string") or b"") + args[1]
            self._put(args[0], "string", v)
            return len(v)
        if n == "strlen":
            return len(self._get(args[0], "string") or b"")
        if n in ("del", "unlink"):
            return sum(1 for k in args if self._live(k) is not None and self.data.pop(k, None) is not None)
        if n == "exists":
            return sum(1 for k in args if self._live(k) is not None)
        if n == "type":
            v = self._live(args[0])
            return (v[0] if v else "none").encode()
        if n in ("expire", "pexpire"):
            v = self._live(args[0])
            if v is None:
                return 0
            self.data[args[0]] = (v[0], v[1], time.monotonic() + float(args[1]) / (1 if n == "expire" else 1000))
            return 1
        if n == "persist":
            v = self._live(args[0])
            if v is None or v[2] is None:
                return 0
            self.data[args[0]] = (v[0], v[1], None)
            return 1
        if n in ("ttl", "pttl"):
            v = self._live(args[0])
            if v is None:
                return -2
            if v[2] is None:
                return -1
            left = v[2] - time.monotonic()
            return int(left) if n == "ttl" else int(left * 1000)
        if n in ("hset", "hmset"):
            h = dict(self._get(args[0], "hash") or {})
            added = sum(1 for i in range(1, len(args), 2) if args[i] not in h)
            for i in range(1, len(args), 2):
                h[args[i]] = args[i + 1]
            self._put(args[0], "hash", h)
            return added if n == "hset" else b"OK"
        if n == "hget":
            return (self._get(args[0], "hash") or {}).get(args[1])
        if n == "hgetall":
            out = []
            for k, v in (self._get(args[0], "hash") or {}).items():
                out += [k, v]
            return out
        if n == "hdel":
            h = dict(self._get(args[0], "hash") or {})
            gone = sum(1 for f in args[1:] if h.pop(f, None) is not None)
            self._put(args[0], "hash", h) if h else self.data.pop(args[0], None)
            return gone
        if n == "hlen":
            return len(self._get(args[0], "hash") or {})
        if n in ("lpush", "rpush"):
            lst = list(self._get(args[0], "list") or [])
            for x in args[1:]:
                lst.insert(0, x) if n == "lpush" else lst.append(x)
            self._put(args[0], "list", lst)
            return len(lst)
        if n == "lrange":
            lst = self._get(args[0], "list") or []
            s, e = int(args[1]), int(args[2])
            e = len(lst) + e if e < 0 else e
            s = max(0, len(lst) + s if s < 0 else s)
            return lst[s:e + 1]
        if n == "llen":
            return len(self._get(args[0], "list") or [])
        if n in ("lpop", "rpop"):
            lst = list(self._get(args[0], "list") or [])
            if not lst:
                return None
            v = lst.pop(0) if n == "lpop" else lst.pop()
            self._put(args[0], "list", lst) if lst else self.data.pop(args[0], None)
            return v
        if n == "sadd":
            s = set(self._get(args[0], "set") or set())
            before = len(s)
            s.update(args[1:])
            self._put(args[0], "set", s)
            return len(s) - before
        if n == "smembers":
            return sorted(self._get(args[0], "set") or set())
        if n == "scard":
            return len(self._get(args[0], "set") or set())
        if n == "srem":
            s = set(self._get(args[0], "set") or set())
            gone = sum(1 for m in args[1:] if m in s and not s.discard(m))
            self._put(args[0], "set", s) if s else self.data.pop(args[0], None)
            return gone
        if n == "sismember":
            return int(args[1] in (self._get(args[0], "set") or set()))
        if n == "publish":
            self.published.append((args[0], args[1]))
            return 0
        if n == "object" and args and args[0].lower() == b"encoding":
            v = self._live(args[1])
            if v is None:
                return None
            if v[0] == "string":
                return b"embstr" if len(v[1]) <= 44 else b"raw"
            return b"listpack" if len(v[1]) <= 128 else b"hashtable"
        if n == "memory" and args and args[0].lower() == b"usage":
            v = self._live(args[1])
            if v is None:
                return None
            return 56 + len(args[1]) + len(repr(v[1]))
        if n == "scan":
            return self._scan(args)
        if n == "dbsize":
            return sum(1 for k in list(self.data) if self._live(k) is not None)
        if n == "flushall":
            self.data.clear()
            return b"OK"
        raise CommandError(f"ERR unknown command '{n}' (the in-process stand-in for Strata Cache runs a subset; "
                           "set CP_STRATA_CACHE_URL for a real Valkey)")

    def _scan(self, args: list[bytes]):
        cursor = int(args[0])
        match, count, typ = b"*", 10, None
        i = 1
        while i < len(args):
            o = args[i].lower()
            if o == b"match":
                match = args[i + 1]
            elif o == b"count":
                count = int(args[i + 1])
            elif o == b"type":
                typ = args[i + 1].decode().lower()
            i += 2
        keys = sorted(k for k in list(self.data) if self._live(k) is not None)
        page = keys[cursor:cursor + count]
        nxt = cursor + count if cursor + count < len(keys) else 0
        pat = match.decode("utf-8", "replace")
        out = [k for k in page if fnmatch.fnmatchcase(k.decode("utf-8", "replace"), pat)
               and (typ is None or self.data[k][0] == typ)]
        return [str(nxt).encode(), out]

    def _acl(self, args: list[bytes]):
        sub = args[0].decode().lower()
        if sub == "setuser":
            name = args[1].decode()
            u = {"on": False, "hashes": set(), "keys": [], "channels": [], "cmds": set(), "selectors": []}
            for r in (x.decode() for x in args[2:]):
                if r.startswith("(") and r.endswith(")"):
                    sel = {"keys": [], "cmds": set()}
                    for x in r[1:-1].split():
                        if x.startswith("%R~") or x.startswith("~"):
                            sel["keys"].append(x.split("~", 1)[1])
                        elif x.startswith("+"):
                            sel["cmds"].add(x[1:])
                    u["selectors"].append(sel)
                elif r == "on":
                    u["on"] = True
                elif r == "off":
                    u["on"] = False
                elif r.startswith("#"):
                    u["hashes"].add(r[1:])
                elif r.startswith("~"):
                    u["keys"].append(r[1:])
                elif r.startswith("%R~"):
                    u["keys"].append(r[3:])
                elif r.startswith("&"):
                    u["channels"].append(r[1:])
                elif r.startswith("+"):
                    u["cmds"].add(r[1:])
            self.users[name] = u
            return b"OK"
        if sub == "deluser":
            return sum(1 for x in args[1:] if self.users.pop(x.decode(), None) is not None)
        if sub == "users":
            return [x.encode() for x in sorted(self.users)]
        if sub == "getuser":
            u = self.users.get(args[1].decode())
            if u is None:
                return None
            return [b"flags", [b"on" if u["on"] else b"off"], b"passwords", [h.encode() for h in sorted(u["hashes"])],
                    b"keys", " ".join("~" + k for k in u["keys"]).encode(),
                    b"channels", " ".join("&" + c for c in u.get("channels", [])).encode(),
                    b"commands", " ".join(sorted("+" + c for c in (u["cmds"] or ["@all"]))).encode()]
        raise CommandError(f"ERR unknown ACL subcommand '{sub}'")


# ---- which one ------------------------------------------------------------------------------------------

_lock = threading.Lock()


def for_platform(platform):
    """The platform's cache connection (made once): the real cluster with CP_STRATA_CACHE_URL, the
    in-process stand-in without."""
    b = getattr(platform, "strata_cache_backend", None)
    if b is not None:
        return b
    with _lock:
        b = getattr(platform, "strata_cache_backend", None)
        if b is None:
            s = platform.settings
            url = (s.strata_cache_url or "").strip()
            b = Valkey(url, s.strata_cache_password) if url else Fake(s.strata_cache_password)
            platform.strata_cache_backend = b
    return b
