"""Who may run what on the customer cache: one Valkey ACL user per project, its key and channel
patterns, the commands it may run, and its passwords.

Verified on the pinned server (Valkey 8.1.12, the image deploy/aws/k8s/cache.yaml runs; the tests
run against the same binary with CP_TEST_CACHE_URL). An ACL key pattern (`~p:<project>:*`) is
checked against a command's *key arguments* only:

  * SCAN (with or without MATCH), KEYS, RANDOMKEY and DBSIZE take no key argument, so a user with
    any key pattern still enumerates every tenant's key names (SCAN 0 returned another project's
    `p:B:secret`; KEYS * likewise) or counts them. They are not on the allow-list. The HTTP API
    offers SCAN itself, as the platform, with MATCH forced under the project's prefix and every
    returned name checked again (routes.py).
  * CLIENT TRACKING ON BCAST with no PREFIX is accepted for a restricted user and would report
    every key anyone changes; CLIENT LIST shows every connection (other tenants' addresses, user
    names, last commands); INFO and DBSIZE show the whole keyspace's size. Not allowed.
  * Key-bearing commands, including the multi-key and store variants (MSET, COPY, RENAME, SMOVE,
    SINTERCARD, GEORADIUS ... STORE, XREAD, BITOP, LCS, OBJECT, MEMORY USAGE, MIGRATE), are refused
    with NOPERM when any key is outside the pattern; SORT's BY and GET options are refused for a
    user without full key access; Lua scripts check each redis.call too. Scripts and functions are
    still not allowed (a busy script blocks every tenant on the server).
  * PUBLISH/SUBSCRIBE and the sharded forms check the channel pattern (`&p:<project>:*`).
  * `databases 1` in the server's config: SELECT, MOVE, SWAPDB and COPY ... DB can't reach a
    database the meter doesn't see (and SELECT, MOVE and SWAPDB aren't allowed anyway).

The allow-list is explicit (no `+@category`): a command a future Valkey adds is refused until it
is reviewed here. Each project user is `reset` first, so nothing from an earlier rule survives.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets

PREFIX_FMT = "p:{pid}:"
PLATFORM_PREFIX = "_cp:"      # the platform's own keys on the cache (counters); no project pattern matches
ADMIN_USER = "cp-admin"       # the control plane: ACL changes, the meter, SCAN for the HTTP API, deletes
PROXY_USER = "cp-proxy"       # the TLS proxy: reads `_cp:proxy:*` (who may connect from where), nothing else
EXPORTER_USER = "cp-exporter"  # the metrics exporter: INFO and the like, no keys
PROJECT_ID = re.compile(r"^prj_[0-9a-f]{20}$")
PASSWORD_CHARS = 40

# ---- commands ---------------------------------------------------------------------------------------

STRING = ("get set setnx setex psetex getset getdel getex getrange setrange append strlen incr incrby "
          "incrbyfloat decr decrby mget mset msetnx lcs substr").split()
BITMAP = "getbit setbit bitcount bitpos bitop bitfield bitfield_ro".split()
KEYSPACE = ("del unlink exists expire pexpire expireat pexpireat expiretime pexpiretime ttl pttl persist type "
            "touch rename renamenx copy object|encoding object|freq object|idletime object|refcount "
            "memory|usage").split()
LIST = ("lpush rpush lpushx rpushx lpop rpop llen lrange lindex lset linsert lrem ltrim lpos lmove rpoplpush "
        "lmpop").split()
HASH = ("hset hsetnx hmset hget hmget hgetall hdel hlen hexists hkeys hvals hincrby hincrbyfloat hstrlen "
        "hrandfield hscan").split()
SET = ("sadd srem smembers sismember smismember scard spop srandmember smove sinter sinterstore sintercard "
       "sunion sunionstore sdiff sdiffstore sscan").split()
ZSET = ("zadd zrem zcard zcount zincrby zscore zmscore zrank zrevrank zrange zrangestore zrangebyscore "
        "zrevrangebyscore zrangebylex zrevrangebylex zrevrange zlexcount zremrangebyrank zremrangebyscore "
        "zremrangebylex zpopmin zpopmax zmpop zrandmember zunion zunionstore zinter zinterstore zintercard zdiff "
        "zdiffstore zscan").split()
STREAM = ("xadd xlen xrange xrevrange xdel xtrim xread xreadgroup xack xpending xclaim xautoclaim xsetid "
          "xgroup|create xgroup|createconsumer xgroup|delconsumer xgroup|destroy xgroup|setid xinfo|stream "
          "xinfo|groups xinfo|consumers").split()
HLL = "pfadd pfcount pfmerge".split()
GEO = ("geoadd geodist geohash geopos georadius georadius_ro georadiusbymember georadiusbymember_ro geosearch "
       "geosearchstore").split()
SORT = "sort sort_ro".split()          # BY/GET are refused by the server for a restricted user (verified)
BLOCKING = "blpop brpop blmove brpoplpush blmpop bzpopmin bzpopmax bzmpop".split()
PUBLISH = "publish spublish".split()
SUBSCRIBE = "subscribe unsubscribe psubscribe punsubscribe ssubscribe sunsubscribe".split()
TRANSACTION = "multi exec discard watch unwatch".split()
# Not RESET: it signs the connection out to the (disabled) default user; the proxy allows one sign-in.
CONNECTION = ("auth hello ping echo quit time command client|setname client|getname client|id client|info "
              "client|setinfo client|reply client|no-touch acl|whoami").split()

DATA = STRING + BITMAP + KEYSPACE + LIST + HASH + SET + ZSET + STREAM + HLL + GEO + SORT
# The Redis protocol (direct TLS access): everything above, blocking reads, pub/sub, transactions.
DIRECT_ALLOWED = tuple(DATA + BLOCKING + PUBLISH + SUBSCRIBE + TRANSACTION + CONNECTION)

# Refused for everyone, whatever a future edit of the lists above says (tests check the ACL rule).
NEVER = frozenset(("keys scan randomkey dbsize info flushdb flushall config debug module monitor save bgsave "
                   "bgrewriteaof shutdown replicaof slaveof sync psync failover cluster acl select swapdb move "
                   "migrate restore dump eval eval_ro evalsha evalsha_ro fcall fcall_ro function script "
                   "client|list client|kill client|tracking client|pause client|unpause client|no-evict "
                   "client|caching client|unblock latency slowlog commandlog lastsave role pubsub "
                   "pubsub|channels pubsub|numsub pubsub|numpat pubsub|shardchannels pubsub|shardnumsub wait "
                   "waitaof memory|stats memory|doctor memory|purge memory|malloc-stats object|help").split())

# What may still run when the project is over its memory quota: reads, and what frees memory.
# Not XREADGROUP: it reads, but it also stores a consumer (its name) and a pending-entries record
# for every entry it delivers, so an over-quota project could still grow by it (verified on 8.1.11).
SHRINKING = frozenset(("del unlink getdel expire pexpire expireat pexpireat persist lpop rpop lmpop ltrim lrem "
                       "spop srem zrem zpopmin zpopmax zmpop zremrangebyrank zremrangebyscore zremrangebylex hdel "
                       "xdel xtrim xack").split())
READS = frozenset(("get getrange strlen mget lcs substr getbit bitcount bitpos bitfield_ro exists expiretime "
                   "pexpiretime ttl pttl type touch object|encoding object|freq object|idletime object|refcount "
                   "memory|usage llen lrange lindex lpos hget hmget hgetall hlen hexists hkeys hvals hstrlen "
                   "hrandfield hscan smembers sismember smismember scard srandmember sinter sintercard sunion sdiff "
                   "sscan zcard zcount zscore zmscore zrank zrevrank zrange zrangebyscore zrevrangebyscore "
                   "zrangebylex zrevrangebylex zrevrange zlexcount zrandmember zunion zinter zintercard zdiff "
                   "zscan xlen xrange xrevrange xread xpending xinfo|stream xinfo|groups "
                   "xinfo|consumers pfcount geodist geohash geopos georadius_ro georadiusbymember_ro geosearch "
                   "sort_ro").split())
OVER_QUOTA_ALLOWED = tuple(c for c in DIRECT_ALLOWED
                           if c in READS or c in SHRINKING or c in CONNECTION or c in TRANSACTION
                           or c in SUBSCRIBE or c in PUBLISH or c in ("blpop", "brpop", "bzpopmin", "bzpopmax",
                                                                     "blmpop", "bzmpop"))


def prefix(project_id: str) -> str:
    check_project(project_id)
    return PREFIX_FMT.format(pid=project_id)


def check_project(project_id: str) -> str:
    if not PROJECT_ID.match(project_id or ""):
        raise ValueError("not a project id")
    return project_id


def username(project_id: str) -> str:
    """The project's ACL user: its id (a project id can't collide with the platform's users)."""
    return check_project(project_id)


# ---- passwords --------------------------------------------------------------------------------------

def new_password() -> str:
    return secrets.token_urlsafe(PASSWORD_CHARS)[:PASSWORD_CHARS]


def sha256_hex(password: str) -> str:
    """What `ACL SETUSER ... #<hash>` takes: the server never sees (or logs) the password itself."""
    return hashlib.sha256(password.encode()).hexdigest()


def internal_password(master_key: str, project_id: str, generation: int) -> str:
    """The password the HTTP API signs in as the project's user with: derived from the platform's
    master key, the project and the cache's generation (bumped by a transfer and by rotation), so it
    is never stored and a new generation stops the old one. Customers never see it. Without a master
    key it would be a constant anyone can compute from a project's (public) ID: refused."""
    if not master_key:
        raise ValueError("Strata Cache needs the platform's master key (CP_MASTER_KEY)")
    key = hashlib.sha256(b"strata-cache-internal\0" + master_key.encode()).digest()
    return hmac.new(key, f"{check_project(project_id)}:{int(generation)}".encode(), hashlib.sha256).hexdigest()


# ---- rules ------------------------------------------------------------------------------------------

def project_rule(project_id: str, password_hashes: list[str], *, on: bool = True, over_quota: bool = False) -> list[str]:
    """The ACL SETUSER arguments for the project's user (after the user name)."""
    pre = prefix(project_id)
    hashes = [h for h in password_hashes if re.fullmatch(r"[0-9a-f]{64}", h or "")]
    allowed = OVER_QUOTA_ALLOWED if over_quota else DIRECT_ALLOWED
    bad = [c for c in allowed if c in NEVER]
    if bad:  # a list edited carelessly never opens these
        raise ValueError(f"never-allowed commands on the allow-list: {bad}")
    return (["reset", "on" if on and hashes else "off"] + ["#" + h for h in hashes]
            + [f"~{pre}*", "resetchannels", f"&{pre}*", "-@all"] + ["+" + c for c in allowed])


# The proxy sizes what an amplifying command (COPY, SUNIONSTORE...) would copy before it lets one
# through, and how many entries an XREADGROUP could add to a group's pending list: these, and only
# these, on project keys (a selector: they can't be combined with the root's HGETALL or INCRBY).
PROXY_SIZING = ("memory|usage", "object|encoding", "xlen")


def proxy_rule(password_hash: str) -> list[str]:
    """The TLS proxy: reads who may connect (`_cp:proxy:*`), counts commands per project and second
    (`_cp:ops:*`, shared with the HTTP API's count) and for usage (`_cp:opsm:*`), counts the bytes it
    lets in (`_cp:wr:*`, shared with the HTTP API: the memory quota between the meter's passes), and
    sizes the sources of amplifying commands (PROXY_SIZING, read-only, on `p:*`). It reads and
    writes no project's values."""
    pre = PLATFORM_PREFIX
    return ["reset", "on", "#" + password_hash, f"%R~{pre}proxy:*", f"~{pre}ops:*", f"~{pre}opsm:*",
            f"~{pre}wr:*", "resetchannels", "-@all", "+hgetall", "+hmget", "+incrby", "+expire", "+ping",
            "+auth", "+hello", "+client|setname",
            "(%R~p:* " + " ".join("+" + c for c in PROXY_SIZING) + ")"]


def exporter_rule(password_hash: str) -> list[str]:
    return ["reset", "on", "#" + password_hash, "resetchannels", "-@all", "+info", "+ping", "+auth", "+hello",
            "+config|get", "+client|setname", "+client|getname", "+slowlog|get", "+slowlog|len", "+latency|latest",
            "+select", "+dbsize"]
