"""The HTTP API's commands: which it runs, where their keys are, and how a project's keys are
prefixed going in and unprefixed coming out.

A customer of the HTTP API sees its own keys without a prefix (`user:1`); on the server they are
`p:<project>:user:1`. Every key argument is prefixed here, and the command then runs as the
project's own ACL user (acl.py), so a key this table got wrong is refused by the server (NOPERM),
never another project's. Channel names (PUBLISH) are prefixed the same way.

Not offered over HTTP, with the reason the API gives: blocking reads, SUBSCRIBE (no long-lived
connection here), MULTI/EXEC/WATCH (use the /multi-exec endpoint), and connection commands. SCAN is
the platform's own (routes.py), KEYS is refused in favour of it.
"""
from __future__ import annotations

from . import acl

CONTAINERS = frozenset({"object", "memory", "xgroup", "xinfo", "client", "acl", "command", "config", "function",
                        "script", "pubsub", "cluster", "latency", "slowlog", "module", "commandlog"})

ONE = frozenset(("get set setnx setex psetex getset getdel getex getrange setrange append strlen incr incrby "
                 "incrbyfloat decr decrby getbit setbit bitcount bitpos bitfield bitfield_ro expire pexpire "
                 "expireat pexpireat expiretime pexpiretime ttl pttl persist type lpush rpush lpushx rpushx lpop "
                 "rpop llen lrange lindex lset linsert lrem ltrim lpos hset hsetnx hmset hget hmget hgetall hdel hlen "
                 "hexists hkeys hvals hincrby hincrbyfloat hstrlen hrandfield hscan sadd srem smembers sismember "
                 "smismember scard spop srandmember sscan zadd zrem zcard zcount zincrby zscore zmscore zrank "
                 "zrevrank zrange zrangebyscore zrevrangebyscore zrangebylex zrevrangebylex zrevrange zlexcount "
                 "zremrangebyrank zremrangebyscore zremrangebylex zpopmin zpopmax zrandmember zscan xadd xlen "
                 "xrange xrevrange xdel xtrim xack xpending xclaim xautoclaim xsetid pfadd geoadd geodist geohash "
                 "geopos georadius_ro georadiusbymember_ro geosearch sort_ro").split())
ALL_ARGS = frozenset("del unlink exists touch mget sinter sunion sdiff pfcount pfmerge".split())
PAIRS = frozenset("mset msetnx".split())
FIRST_TWO = frozenset("rename renamenx copy lmove rpoplpush smove lcs zrangestore geosearchstore".split())
DEST_THEN_ALL = frozenset("sinterstore sunionstore sdiffstore".split())
NUMKEYS_AT_1 = frozenset("sintercard zunion zinter zdiff zintercard lmpop zmpop".split())
DEST_NUMKEYS_AT_2 = frozenset("zunionstore zinterstore zdiffstore".split())
KEY_AT_2 = frozenset(("object|encoding object|freq object|idletime object|refcount memory|usage xgroup|create "
                      "xgroup|createconsumer xgroup|delconsumer xgroup|destroy xgroup|setid xinfo|stream "
                      "xinfo|groups xinfo|consumers").split())
STREAMS = frozenset("xread xreadgroup".split())
BLOCKING_LAST_TIMEOUT = frozenset("blpop brpop bzpopmin bzpopmax".split())   # TLS only
BLOCKING_NUMKEYS_AT_2 = frozenset("blmpop bzmpop".split())                   # TLS only
STORE_OPTION = frozenset("georadius georadiusbymember sort".split())

PLATFORM = frozenset({"scan"})                      # run by the platform, under the project's prefix
LOCAL = frozenset({"ping", "echo", "time"})         # no key; run as the project's user
HTTP_ALLOWED = frozenset(c for c in acl.DATA + acl.PUBLISH if c not in acl.BLOCKING) | LOCAL | PLATFORM
NOT_OVER_HTTP = {
    **{c: "it blocks: over HTTP, poll instead (or use the Redis protocol over TLS)" for c in acl.BLOCKING},
    **{c: "subscriptions need a connection: use the Redis protocol over TLS" for c in acl.SUBSCRIBE},
    **{c: "send transactions to /multi-exec" for c in acl.TRANSACTION},
    "keys": "KEYS scans the whole keyspace: use SCAN with MATCH (it only sees your keys)",
}


class Refused(Exception):
    """A command the HTTP API won't run, and why (the message is the customer's)."""


def name_of(argv: list) -> str:
    def s(a) -> str:
        return a.decode("latin-1") if isinstance(a, (bytes, bytearray)) else str(a)

    n = s(argv[0]).lower()
    if n in CONTAINERS and len(argv) > 1:
        return f"{n}|{s(argv[1]).lower()}"
    return n


def _numkeys(argv: list[str], at: int) -> list[int]:
    try:
        n = int(argv[at])
    except (IndexError, ValueError):
        raise Refused("numkeys must be a number") from None
    if n < 1 or at + n > len(argv) - 1:
        raise Refused("numkeys must be at least 1 and at most the number of keys given")
    return list(range(at + 1, at + 1 + n))


def key_positions(argv: list[str], *, http: bool = True) -> list[int]:
    """The indexes in argv (argv[0] is the command) that are keys. Refused over HTTP: options that
    name keys the API can't prefix safely (SORT BY/GET, COPY ... DB) and XREAD's BLOCK. The TLS proxy
    (http=False) only needs the positions: the server refuses those options itself."""
    name, n = name_of(argv), len(argv)
    argv = [a.decode("latin-1") if isinstance(a, (bytes, bytearray)) else a for a in argv]
    if name in ONE:
        return [1] if n > 1 else []
    if name in ALL_ARGS:
        return list(range(1, n))
    if name in PAIRS:
        return list(range(1, n, 2))
    if name in FIRST_TWO:
        if http and name == "copy" and any(str(a).lower() == "db" for a in argv[3:]):
            raise Refused("COPY ... DB isn't available: the cache has one database")
        return [i for i in (1, 2) if i < n]
    if name in DEST_THEN_ALL:
        return list(range(1, n))
    if name == "bitop":
        return list(range(2, n))
    if name in NUMKEYS_AT_1:
        return _numkeys(argv, 1)
    if name in DEST_NUMKEYS_AT_2:
        return ([1] if n > 1 else []) + _numkeys(argv, 2)
    if name in KEY_AT_2:
        return [2] if n > 2 else []
    if name in BLOCKING_LAST_TIMEOUT:
        return list(range(1, n - 1))
    if name in BLOCKING_NUMKEYS_AT_2:
        return _numkeys(argv, 2)
    if name in ("blmove", "brpoplpush"):
        return [i for i in (1, 2) if i < n]
    if name in STREAMS:
        up = [str(a).lower() for a in argv]
        if http and "block" in up:
            raise Refused("XREAD ... BLOCK blocks: over HTTP, poll instead")
        if "streams" not in up:
            return []
        s = up.index("streams")
        rest = n - s - 1
        if rest < 2 or rest % 2:
            raise Refused("XREAD needs a key and an ID for each stream")
        return list(range(s + 1, s + 1 + rest // 2))
    if name in STORE_OPTION:
        out = [1] if n > 1 else []
        up = [str(a).lower() for a in argv]
        if http and name == "sort" and ("by" in up[2:] or "get" in up[2:]):
            raise Refused("SORT ... BY and GET aren't available: they read keys by pattern")
        for i, a in enumerate(up):
            if i >= 2 and a in ("store", "storedist") and i + 1 < n:
                out.append(i + 1)
        return out
    return []


def channel_positions(argv: list[str]) -> list[int]:
    return [1] if name_of(argv) in ("publish", "spublish") and len(argv) > 1 else []


def check(argv: list[str]) -> str:
    """The command's name, if the HTTP API runs it; Refused otherwise."""
    if not argv:
        raise Refused("empty command")
    name = name_of(argv)
    if name in NOT_OVER_HTTP:
        raise Refused(f"{name.upper()} isn't available over HTTP: {NOT_OVER_HTTP[name]}")
    if name not in HTTP_ALLOWED:
        raise Refused(f"{name.upper().replace('|', ' ')} isn't available on Strata Cache")
    return name


def growing(name: str) -> bool:
    """Whether the command can add to the project's memory (refused while it is over its quota)."""
    return not (name in acl.READS or name in acl.SHRINKING or name in LOCAL or name in PLATFORM
                or name in ("publish", "spublish"))


def prefixed(argv: list[str], project_id: str) -> list[str]:
    pre = acl.prefix(project_id)
    out = list(argv)
    for i in key_positions(argv):
        out[i] = pre + out[i]
    for i in channel_positions(argv):
        out[i] = pre + out[i]
    return out


def _strip(value, pre: bytes):
    if isinstance(value, bytes) and value.startswith(pre):
        return value[len(pre):]
    if isinstance(value, str) and value.startswith(pre.decode()):
        return value[len(pre):]
    return value


def unprefixed(name: str, result, project_id: str):
    """Key names in a result, without the project's prefix (LMPOP/ZMPOP: [key, ...]; XREAD: [[key,
    entries], ...])."""
    pre = acl.prefix(project_id).encode()
    if name in ("lmpop", "zmpop") and isinstance(result, list) and result:
        return [_strip(result[0], pre)] + list(result[1:])
    if name in STREAMS and isinstance(result, list):
        return [[_strip(s[0], pre)] + list(s[1:]) if isinstance(s, list) and s else s for s in result]
    if name in STREAMS and isinstance(result, dict):
        return {_strip(k, pre): v for k, v in result.items()}
    return result


# ---- what one command may cost the shared server (TM-CACHE-6) ----------------------------------------------
#
# Used by the HTTP API (routes.py) and the TLS proxy (proxy.py) alike, before a command runs.

MAX_KEYS = 64                 # keys in one command...
MAX_KEYS_CHEAP = 1000         # ... but these do O(1) work a key, so a pipeline's worth is fine
CHEAP_MULTI = frozenset("mget mset msetnx del unlink exists touch blpop brpop bzpopmin bzpopmax".split())
# Set, sorted-set, HyperLogLog and bitmap algebra (and XREAD's streams): naming a key twice redoes
# the work for each copy (verified on 8.1.11: one 100k-member set named 1,000 times in SUNIONSTORE
# held the single-threaded server for 3.8 s), so a key may appear once.
HEAVY = frozenset(("sinter sinterstore sunion sunionstore sdiff sdiffstore sintercard zunion zunionstore zinter "
                   "zinterstore zdiff zdiffstore zintercard pfcount pfmerge bitop xread xreadgroup lmpop zmpop "
                   "blmpop bzmpop").split())
DEST_FIRST = frozenset("sinterstore sunionstore sdiffstore zunionstore zinterstore zdiffstore bitop pfmerge".split())

OVERHEAD = 64                 # bytes a stored element can cost beyond its own (dict entry, sds, skiplist node)
HLL_BYTES = 12_304 + OVERHEAD  # a dense HyperLogLog: PFADD/PFMERGE can make one from a few bytes
PEL_BYTES = 128               # a pending entry (XREADGROUP) in a group's list and its consumer's
COMPACT = frozenset({"listpack", "intset", "embstr", "int"})
# The commands that store a copy of (part of) existing keys: what they may add is sized from their
# sources (MEMORY USAGE), never from the request's few bytes.
AMPLIFYING = frozenset(("copy sinterstore sunionstore sdiffstore zunionstore zinterstore zdiffstore zrangestore "
                        "geosearchstore georadius georadiusbymember sort bitop").split())


def _s(a) -> str:
    return a.decode("latin-1") if isinstance(a, (bytes, bytearray)) else str(a)


def _len(a) -> int:
    return len(a) if isinstance(a, (bytes, bytearray)) else len(str(a).encode())


def _int(a, what: str) -> int:
    s = _s(a)
    if not s or not (s.isdigit() or (s[0] == "-" and s[1:].isdigit())) or not s.isascii():
        raise Refused(f"{what} must be an integer")
    return int(s)


def check_keys(argv: list, *, http: bool = True) -> None:
    """At most MAX_KEYS keys in one command (MAX_KEYS_CHEAP for the O(1)-a-key ones), and no key twice
    where a copy redoes work. A destination may also be a source (SUNIONSTORE a a b), and the
    two-key commands (RENAME, COPY, LMOVE a a: a rotation) may name one key twice."""
    name = name_of(argv)
    pos = key_positions(argv, http=http)
    limit = MAX_KEYS_CHEAP if name in CHEAP_MULTI else MAX_KEYS
    if len(pos) > limit:
        raise Refused(f"at most {limit:,} keys in one {name.upper()}")
    if name in FIRST_TWO or name in ("blmove", "brpoplpush") or len(pos) < 2:
        return
    src = pos[1:] if name in DEST_FIRST else pos
    seen = set()
    for i in src:
        k = bytes(argv[i]) if isinstance(argv[i], (bytes, bytearray)) else str(argv[i]).encode()
        if k in seen:
            raise Refused(f"the same key twice in one {name.upper()}: name each key once")
        seen.add(k)


def _bitfield_end(argv: list) -> int:
    """The last bit a BITFIELD's SET/INCRBY writes (0 for GET only)."""
    end, i, n = 0, 2, len(argv)
    while i < n:
        op = _s(argv[i]).lower()
        if op == "overflow" and i + 1 < n:
            i += 2
            continue
        if op not in ("get", "set", "incrby") or i + 2 >= n:
            raise Refused("BITFIELD takes GET, SET, INCRBY and OVERFLOW")
        typ, off = _s(argv[i + 1]).lower(), _s(argv[i + 2])
        if len(typ) < 2 or typ[0] not in "iu" or not typ[1:].isdigit():
            raise Refused("a BITFIELD type is i<bits> or u<bits>")
        bits = int(typ[1:])
        at = _int(off[1:], "a BITFIELD offset") * bits if off.startswith("#") else _int(off, "a BITFIELD offset")
        if op != "get":
            end = max(end, at + bits)
            i += 4
        else:
            i += 3
    return end


def sources(argv: list) -> list[tuple[bytes, str]]:
    """What has to be sized before this command may run: (key, "bytes") for the sources an
    amplifying command copies, (key, "entries") for the streams an XREADGROUP delivers from."""
    name = name_of(argv)
    k = lambda i: bytes(argv[i]) if isinstance(argv[i], (bytes, bytearray)) else str(argv[i]).encode()  # noqa: E731
    if name == "xreadgroup":
        if any(_s(a).lower() == "noack" for a in argv[1:]):
            return []
        return [(k(i), "entries") for i in key_positions(argv, http=False)]
    if name not in AMPLIFYING:
        return []
    if name in ("georadius", "georadiusbymember", "sort"):
        if not any(_s(a).lower() in ("store", "storedist") for a in argv[2:]):
            return []  # a read
        return [(k(1), "bytes")]
    if name in ("zrangestore", "geosearchstore"):
        return [(k(2), "bytes")] if len(argv) > 2 else []
    pos = key_positions(argv, http=False)
    return [(k(i), "bytes") for i in (pos[1:] if name in DEST_FIRST else pos[:1])]


def growth(argv: list, max_value: int, sizes: dict | None = None) -> int:
    """An upper bound on the bytes this command can add to the project's memory: its arguments plus
    OVERHEAD each, the size SETRANGE/SETBIT/BITFIELD make (refused beyond the plan's largest value),
    a dense HyperLogLog, an XREADGROUP's pending entries, or what an amplifying command copies
    (`sizes`: {(key, kind): n} for sources(argv); see backend.size_sources). 0 for what doesn't grow."""
    name = name_of(argv)
    if not growing(name):
        return 0
    base = sum(_len(a) for a in argv[1:]) + OVERHEAD * (len(argv) - 1)
    if name in ("setrange", "setbit", "bitfield"):
        if name == "setrange":
            end = _int(argv[2], "the offset") + _len(argv[3]) if len(argv) > 3 else 0
        elif name == "setbit":
            end = (_int(argv[2], "the bit offset") >> 3) + 1 if len(argv) > 2 else 0
        else:
            end = (_bitfield_end(argv) + 7) >> 3
        if end > max_value:
            raise Refused(f"that would make a value of {end:,} bytes: this plan's values are at most "
                          f"{max_value:,} bytes")
        return base + max(0, end)
    if name in ("pfadd", "pfmerge"):
        return base + HLL_BYTES
    need = sources(argv)
    if not need:
        return base
    sizes = sizes or {}
    if name == "xreadgroup":
        up = [_s(a).lower() for a in argv]
        count = _int(argv[up.index("count") + 1], "COUNT") if "count" in up and up.index("count") + 1 < len(argv) \
            else None
        return base + sum(min(int(sizes.get(x, 0)), count if count is not None else 1 << 62) for x in need) * PEL_BYTES
    # A copy can be bigger than its source when a small, compact encoding (listpack, intset) becomes
    # a hash table: at most 2x a source, 8x (and 4 KB) one of the compact encodings.
    out = base
    for key, _ in need:
        n, enc = sizes.get((key, "bytes"), 0), sizes.get((key, "encoding"), "")
        out += (8 * int(n) + 4096) if enc in COMPACT else 2 * int(n)
    return out
