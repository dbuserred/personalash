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


def name_of(argv: list[str]) -> str:
    n = str(argv[0]).lower()
    if n in CONTAINERS and len(argv) > 1:
        return f"{n}|{str(argv[1]).lower()}"
    return n


def _numkeys(argv: list[str], at: int) -> list[int]:
    try:
        n = int(argv[at])
    except (IndexError, ValueError):
        raise Refused("numkeys must be a number") from None
    if n < 1 or at + n > len(argv) - 1:
        raise Refused("numkeys must be at least 1 and at most the number of keys given")
    return list(range(at + 1, at + 1 + n))


def key_positions(argv: list[str]) -> list[int]:
    """The indexes in argv (argv[0] is the command) that are keys. Refused: options that name keys
    the API can't prefix safely (SORT BY/GET, COPY ... DB)."""
    name, n = name_of(argv), len(argv)
    if name in ONE:
        return [1] if n > 1 else []
    if name in ALL_ARGS:
        return list(range(1, n))
    if name in PAIRS:
        return list(range(1, n, 2))
    if name in FIRST_TWO:
        if name == "copy" and any(str(a).lower() == "db" for a in argv[3:]):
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
    if name in STREAMS:
        up = [str(a).lower() for a in argv]
        if "block" in up:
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
        if name == "sort" and ("by" in up[2:] or "get" in up[2:]):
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
