"""Limits and caches shared by every API process of a region (Valkey), or held in this process.

The rate limits, concurrency caps and cross-request caches that used to live in one process's
memory draw on one backend here:

  * token buckets (`Bucket`): taken atomically, refilled from the server's clock;
  * sliding windows (`Window`): at most N events in the last T seconds, per key;
  * fixed windows (`Counter`): a count per key that resets every T seconds;
  * counting semaphores (`Semaphore`): N slots per key, each slot expiring after its TTL unless
    its holder renews it, so a pod that dies holding one can't keep it forever;
  * a cache (`Cache`): values with a TTL, MAC'd so that whoever can write to Valkey can't forge one.

Without CP_VALKEY_URL (local development, tests, the demo) every one of them is this process's own,
with the semantics the code always had. With it, they are the region's: every replica draws on the
same bucket, window, slot or entry, keyed `cp:<region>:<limiter>:<key>` (tenant, project or
principal IDs; client addresses hashed; never a secret).

Fail-safe policy, when Valkey is configured but doesn't answer (connect 200 ms, read 250 ms):
  * a call that fails is answered from this process's own state instead, as without Valkey: the
    limits become per process (at most N times the limit with N replicas), never off, and no
    request fails because of the cache;
  * this process then stops asking Valkey for RETRY_AFTER_S, so an outage costs one timeout
    every few seconds, not one per request, and tries again after;
  * a warning is logged at most once a minute (the error's type only: never the URL, never the
    token), `cp_shared_limits_fallback` (/metrics) is 1 while it lasts, and /healthz says
    `"shared_limits": "fallback"` (the pod stays ready).
A slot taken from one backend is released to that backend; one Valkey never hears about expires
with its TTL.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from collections import deque
from contextlib import contextmanager

log = logging.getLogger(__name__)

CONNECT_TIMEOUT_S = 0.2
READ_TIMEOUT_S = 0.25
RETRY_AFTER_S = 5.0       # after a failure, this process uses its own state this long
WARN_EVERY_S = 60.0
MAX_VALUE_BYTES = 512 * 1024  # a cache entry larger than this stays in this process
_NAME = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,40}$")
_PLAIN = re.compile(r"^[A-Za-z0-9_.:|@-]{1,160}$")


class Unavailable(Exception):
    """Valkey didn't answer (or answered an error). The message is the error's type only."""


# ---- in this process ------------------------------------------------------------------------------

class Local:
    """This process's own state: what every limiter did before Valkey, and what it does without
    it or while it is unreachable. Times are monotonic unless the caller passes `now` (the
    management API's buckets use the control plane's clock, so tests can move it)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.freed = threading.Condition(self.lock)
        self.buckets: dict[str, tuple[float, float]] = {}   # key -> (tokens, at)
        self.windows: dict[str, deque] = {}                 # key -> event times
        self.counters: dict[str, tuple[int, float]] = {}    # key -> (count, window end)
        self.slots: dict[str, dict[str, float]] = {}        # key -> {holder: expiry}
        self.entries: dict[str, tuple[float, object]] = {}  # key -> (expiry, value)

    # token buckets
    def take(self, key: str, burst: int, refill: float, now: float | None = None,
             max_keys: int = 0) -> tuple[bool, float]:
        """(taken, tokens left). A refused take still records the refill, as the limiters did."""
        now = time.monotonic() if now is None else now
        with self.lock:
            if max_keys and len(self.buckets) >= max_keys:  # bounded: drop the buckets already full again
                for k in [k for k, (t, at) in self.buckets.items() if t + (now - at) * refill >= burst]:
                    del self.buckets[k]
            tokens, at = self.buckets.get(key, (float(burst), now))
            tokens = min(float(burst), tokens + (now - at) * refill)
            if tokens < 1:
                self.buckets[key] = (tokens, now)
                return False, tokens
            self.buckets[key] = (tokens - 1, now)
            return True, tokens - 1

    def level(self, key: str, burst: int, refill: float, now: float | None = None) -> float:
        now = time.monotonic() if now is None else now
        with self.lock:
            tokens, at = self.buckets.get(key, (float(burst), now))
        return min(float(burst), tokens + max(0.0, now - at) * refill)

    # sliding windows
    def hit(self, key: str, limit: int, window_s: float) -> bool:
        now = time.monotonic()
        with self.lock:
            q = self.windows.setdefault(key, deque())
            while q and now - q[0] > window_s:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    # fixed windows
    def incr(self, key: str, window_s: float) -> int:
        now = time.monotonic()
        with self.lock:
            n, end = self.counters.get(key, (0, now + window_s))
            if now >= end:
                n, end = 0, now + window_s
            self.counters[key] = (n + 1, end)
            return n + 1

    # semaphores
    def _live(self, key: str, now: float) -> dict[str, float]:
        held = self.slots.setdefault(key, {})
        for h in [h for h, exp in held.items() if exp <= now]:
            del held[h]
        return held

    def acquire(self, key: str, limit: int, ttl_s: float, holder: str, wait_s: float = 0.0) -> bool:
        deadline = time.monotonic() + wait_s
        with self.lock:
            while True:
                now = time.monotonic()
                held = self._live(key, now)
                if len(held) < limit:
                    held[holder] = now + ttl_s
                    return True
                if now >= deadline:
                    if not held:
                        self.slots.pop(key, None)
                    return False
                self.freed.wait(deadline - now)

    def renew(self, key: str, holder: str, ttl_s: float) -> bool:
        with self.lock:
            held = self._live(key, time.monotonic())
            if holder not in held:
                return False
            held[holder] = time.monotonic() + ttl_s
            return True

    def release(self, key: str, holder: str) -> None:
        with self.lock:
            held = self.slots.get(key)
            if held is not None:
                held.pop(holder, None)
                if not held:
                    del self.slots[key]
            self.freed.notify_all()

    def held(self, key: str) -> int:
        with self.lock:
            return len(self._live(key, time.monotonic()))

    # cache
    def get(self, key: str):
        with self.lock:
            hit = self.entries.get(key)
            if hit is None:
                return None
            if hit[0] <= time.monotonic():
                del self.entries[key]
                return None
            return hit[1]

    def set(self, key: str, value, ttl_s: float, max_keys: int = 10_000) -> None:
        now = time.monotonic()
        with self.lock:
            if len(self.entries) >= max_keys:  # bounded: drop the expired, then the oldest
                gone = [k for k, (exp, _) in self.entries.items() if exp <= now] or list(self.entries)[:max_keys // 4]
                for k in gone:
                    self.entries.pop(k, None)
            self.entries[key] = (now + ttl_s, value)

    def delete(self, key: str) -> None:
        with self.lock:
            self.entries.pop(key, None)


# ---- in Valkey -------------------------------------------------------------------------------------

# Every script reads the server's clock (TIME), never the caller's: replicas whose clocks differ
# still agree on one bucket. Numbers go back as strings (Lua numbers become integers on the wire).
_NOW = "local t = redis.call('TIME') local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000) "
_LUA = {
    # KEYS[1] bucket; ARGV burst, refill per second, peek (1: don't take, don't write)
    "take": _NOW + """
local burst, refill, peek = tonumber(ARGV[1]), tonumber(ARGV[2]), ARGV[3] == '1'
local v = redis.call('HMGET', KEYS[1], 'tokens', 'at')
local tokens, at = tonumber(v[1]) or burst, tonumber(v[2]) or now
if now > at then tokens = math.min(burst, tokens + (now - at) / 1000 * refill) else tokens = math.min(burst, tokens) end
if peek then return {0, tostring(tokens)} end
local ok = 0
if tokens >= 1 then tokens = tokens - 1 ok = 1 end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'at', tostring(math.max(now, at)))
local full = 86400000
if refill > 0 then full = math.ceil((burst - tokens) / refill * 1000) end
redis.call('PEXPIRE', KEYS[1], math.min(full, 86400000) + 1000)
return {ok, tostring(tokens)}
""",
    # KEYS[1] window; ARGV limit, window ms, event id
    "hit": _NOW + """
local limit, window = tonumber(ARGV[1]), tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
if redis.call('ZCARD', KEYS[1]) >= limit then return 0 end
redis.call('ZADD', KEYS[1], now, ARGV[3])
redis.call('PEXPIRE', KEYS[1], window)
return 1
""",
    # KEYS[1] counter; ARGV window ms
    "incr": """
local n = redis.call('INCR', KEYS[1])
if n == 1 or redis.call('PTTL', KEYS[1]) < 0 then redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[1])) end
return n
""",
    # KEYS[1] slots (holder -> expiry ms); ARGV limit, ttl ms, holder
    "acquire": _NOW + """
local limit, ttl = tonumber(ARGV[1]), tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
if redis.call('ZCARD', KEYS[1]) >= limit then return 0 end
redis.call('ZADD', KEYS[1], now + ttl, ARGV[3])
if redis.call('PTTL', KEYS[1]) < ttl then redis.call('PEXPIRE', KEYS[1], ttl) end
return 1
""",
    # KEYS[1] slots; ARGV ttl ms, holder
    "renew": _NOW + """
local ttl = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
if not redis.call('ZSCORE', KEYS[1], ARGV[2]) then return 0 end
redis.call('ZADD', KEYS[1], 'XX', now + ttl, ARGV[2])
if redis.call('PTTL', KEYS[1]) < ttl then redis.call('PEXPIRE', KEYS[1], ttl) end
return 1
""",
    "held": _NOW + """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
return redis.call('ZCARD', KEYS[1])
""",
}


class Valkey:
    """The region's Valkey (or any Redis-protocol server). Each call raises Unavailable on any
    failure; the limiters fall back to their own state then (the module's policy)."""

    def __init__(self, url: str, token: str = "", *, client=None):
        if client is None:
            import valkey  # the `valkey` extra; imported only when CP_VALKEY_URL is set

            kw = {"socket_connect_timeout": CONNECT_TIMEOUT_S, "socket_timeout": READ_TIMEOUT_S,
                  "health_check_interval": 30, "client_name": "control-plane"}
            if token:
                kw["password"] = token
            if url.lower().startswith(("rediss://", "valkeys://")):
                # The server's certificate is checked against the system's CAs and its name
                # (ElastiCache's are Amazon's), TLS 1.2 at least.
                import ssl

                kw.update(ssl_cert_reqs="required", ssl_check_hostname=True,
                          ssl_min_version=ssl.TLSVersion.TLSv1_2)
            client = valkey.Valkey.from_url(url, **kw)
        self.client = client
        self._scripts = {n: client.register_script(src) for n, src in _LUA.items()}

    def _run(self, fn):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - connection, timeout, auth, a READONLY replica...
            raise Unavailable(type(exc).__name__) from None

    def _script(self, name: str, key: str, *args):
        return self._run(lambda: self._scripts[name](keys=[key], args=list(args)))

    def ping(self) -> bool:
        return bool(self._run(self.client.ping))

    def take(self, key, burst, refill, now=None, max_keys=0):
        ok, left = self._script("take", key, burst, refill, 0)
        return int(ok) == 1, float(left)

    def level(self, key, burst, refill, now=None):
        return float(self._script("take", key, burst, refill, 1)[1])

    def hit(self, key, limit, window_s):
        return int(self._script("hit", key, limit, int(window_s * 1000), secrets.token_hex(8))) == 1

    def incr(self, key, window_s):
        return int(self._script("incr", key, int(window_s * 1000)))

    def acquire(self, key, limit, ttl_s, holder, wait_s=0.0):
        deadline, pause = time.monotonic() + wait_s, 0.02
        while True:
            if int(self._script("acquire", key, limit, int(ttl_s * 1000), holder)) == 1:
                return True
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            time.sleep(min(pause, left))
            pause = min(pause * 2, 0.25)

    def renew(self, key, holder, ttl_s):
        return int(self._script("renew", key, int(ttl_s * 1000), holder)) == 1

    def release(self, key, holder):
        self._run(lambda: self.client.zrem(key, holder))

    def held(self, key):
        return int(self._script("held", key))

    def get(self, key):
        return self._run(lambda: self.client.get(key))

    def set(self, key, value, ttl_s, max_keys=0):
        self._run(lambda: self.client.set(key, value, px=max(1, int(ttl_s * 1000))))

    def delete(self, key):
        self._run(lambda: self.client.delete(key))


# ---- which one this process uses -------------------------------------------------------------------

class _State:
    def __init__(self):
        self.lock = threading.Lock()
        self.backend: Valkey | None = None
        self.configured = False
        self.prefix = "cp:local"
        self.mac_key = secrets.token_bytes(32)
        self.down_until = 0.0
        self.warned_at = -WARN_EVERY_S
        self.fallbacks = 0
        self.failing = False


_state = _State()


def configure(settings) -> None:
    """Called by create_app. Without CP_VALKEY_URL everything stays in this process."""
    url = (getattr(settings, "valkey_url", "") or "").strip()
    token = (getattr(settings, "valkey_token", "") or "").strip()
    st = _state
    with st.lock:
        st.prefix = f"cp:{settings.region}"
        mk = getattr(settings, "master_key", "") or ""
        st.mac_key = hashlib.sha256(b"cp-shared-cache\0" + mk.encode()).digest() if mk else secrets.token_bytes(32)
        st.down_until, st.failing, st.warned_at = 0.0, False, -WARN_EVERY_S
        old, st.backend, st.configured = st.backend, None, bool(url)
    if old is not None:
        try:
            old.client.close()
        except Exception:  # noqa: BLE001
            pass
    if not url:
        return
    if url.split("://", 1)[0].lower() not in ("redis", "rediss", "valkey", "valkeys"):
        _failed("unsupported URL scheme")
        return
    try:
        backend = Valkey(url, token)
    except Exception as exc:  # noqa: BLE001 - e.g. the valkey package isn't installed
        _failed(type(exc).__name__)
        return
    with st.lock:
        st.backend = backend


def use(backend: Valkey | None, region: str = "test") -> None:
    """Tests: this backend (or none: this process only), without settings."""
    with _state.lock:
        _state.backend, _state.configured = backend, backend is not None
        _state.prefix, _state.down_until, _state.failing = f"cp:{region}", 0.0, False
        _state.warned_at = -WARN_EVERY_S


def remote() -> Valkey | None:
    """The region's Valkey, unless it isn't configured or failed in the last RETRY_AFTER_S."""
    st = _state
    b = st.backend
    if b is None or time.monotonic() < st.down_until:
        return None
    return b


def _failed(reason: str) -> None:
    st = _state
    now = time.monotonic()
    with st.lock:
        st.down_until = now + RETRY_AFTER_S
        st.fallbacks += 1
        st.failing = True
        warn = now - st.warned_at >= WARN_EVERY_S
        if warn:
            st.warned_at = now
    if warn:
        log.warning("shared limits: Valkey unavailable (%s); this process uses its own limits and caches "
                    "until it answers (retrying every %gs)", reason, RETRY_AFTER_S)


def _ok() -> None:
    if _state.failing:
        with _state.lock:
            _state.failing = False
        log.info("shared limits: Valkey answers again; limits are shared by every replica")


def status() -> dict:
    """For /healthz and /metrics: "local" (no Valkey configured), "valkey" or "fallback"."""
    st = _state
    if not st.configured:
        mode = "local"
    else:
        mode = "fallback" if st.failing or st.backend is None else "valkey"
    return {"mode": mode, "fallbacks": st.fallbacks}


def key_for(name: str, key: str, hashed: bool = False) -> str:
    """`cp:<region>:<limiter>:<key>`. A key that isn't plain ID characters, is long, or holds
    personal data (client addresses: `hashed`) is replaced by its hash, so a caller-chosen value
    can't make an odd or huge key."""
    key = str(key)
    if hashed or not _PLAIN.match(key):
        key = "h." + hashlib.sha256(key.encode()).hexdigest()[:32]
    return f"{_state.prefix}:{name}:{key}"


def on_valkey(name: str, key: str, fn, *, hashed: bool = False) -> tuple[bool, object]:
    """(True, fn(valkey, its key)), or (False, None) when Valkey isn't configured or doesn't
    answer: the caller then uses its own state (the policy above)."""
    b = remote()
    if b is None:
        return False, None
    try:
        out = fn(b, key_for(name, key, hashed))
    except Unavailable as exc:
        _failed(str(exc))
        return False, None
    _ok()
    return True, out


class _Shared:
    def __init__(self, name: str, *, hashed: bool = False):
        if not _NAME.match(name):
            raise ValueError(f"bad limiter name {name!r}")
        self.name, self.hashed = name, hashed
        self.local = Local()

    def _do(self, key: str, fn):
        """fn(backend, key) on Valkey if it can be reached, else on this process's own state."""
        done, out = on_valkey(self.name, key, fn, hashed=self.hashed)
        return out if done else fn(self.local, key)


class Bucket(_Shared):
    """Token buckets: `burst` tokens, refilled at `refill` a second."""

    def take(self, key: str, burst: int, refill: float, *, now: float | None = None,
             max_keys: int = 0) -> tuple[bool, float]:
        return self._do(key, lambda b, k: b.take(k, burst, refill, now, max_keys))

    def level(self, key: str, burst: int, refill: float, *, now: float | None = None) -> float:
        return self._do(key, lambda b, k: b.level(k, burst, refill, now))


class Window(_Shared):
    """At most `limit` events in any `window_s` seconds, per key (a sliding log). `hits` is this
    process's own log (tests clear it)."""

    def __init__(self, name: str, **kw):
        super().__init__(name, **kw)
        self.hits = self.local.windows
        self.lock = self.local.lock

    def take(self, key: str, limit: int, window_s: float) -> bool:
        return self._do(key, lambda b, k: b.hit(k, limit, window_s))


class Counter(_Shared):
    """A count per key that starts again every `window_s` seconds (a fixed window)."""

    def incr(self, key: str, window_s: float) -> int:
        return self._do(key, lambda b, k: b.incr(k, window_s))


class Slot:
    """A slot taken from one backend, renewed and released there. While Valkey is down (the
    policy above) a Valkey slot isn't touched: it expires with its TTL."""

    def __init__(self, sem: "Semaphore", backend, key: str, holder: str, ttl_s: float):
        self.sem, self.backend, self.key, self.holder, self.ttl_s = sem, backend, key, holder, ttl_s

    def _reachable(self) -> bool:
        return self.backend is self.sem.local or remote() is self.backend

    def renew(self) -> bool:
        if not self._reachable():
            return True
        try:
            return self.backend.renew(self.key, self.holder, self.ttl_s)
        except Unavailable as exc:
            _failed(str(exc))
            return True  # it expires on its own if Valkey lost it

    def release(self) -> None:
        if not self._reachable():
            return
        try:
            self.backend.release(self.key, self.holder)
        except Unavailable as exc:
            _failed(str(exc))  # it expires with its TTL


class Semaphore(_Shared):
    """`limit` slots per key. A slot expires `ttl_s` after it was taken or last renewed, so choose
    a TTL longer than the work it guards (or renew it). `slots` is this process's own."""

    def __init__(self, name: str, **kw):
        super().__init__(name, **kw)
        self.slots = self.local.slots

    def acquire(self, key: str, limit: int, ttl_s: float, wait_s: float = 0.0) -> Slot | None:
        holder = secrets.token_hex(12)

        def go(b, k):
            return Slot(self, b, k, holder, ttl_s) if b.acquire(k, limit, ttl_s, holder, wait_s) else None
        return self._do(key, go)

    def held(self, key: str) -> int:
        return self._do(key, lambda b, k: b.held(k))

    @contextmanager
    def hold(self, key: str, limit: int, ttl_s: float, wait_s: float = 0.0):
        """A slot for the block, or None (the caller refuses); released after it."""
        s = self.acquire(key, limit, ttl_s, wait_s)
        try:
            yield s
        finally:
            if s is not None:
                s.release()


class Cache(_Shared):
    """Values with a TTL. In Valkey they are JSON (`dumps`/`loads` convert) under an HMAC keyed
    from the platform key: an entry someone else wrote into Valkey is a miss, not a value. The
    signed body carries a wall-clock expiry (`exp`), so a sealed entry written back into Valkey
    without its TTL is a miss once that has passed (TM-VALKEY-7)."""

    def __init__(self, name: str, *, dumps=None, loads=None, **kw):
        super().__init__(name, **kw)
        self.dumps, self.loads = dumps or (lambda v: v), loads or (lambda v: v)

    def _seal(self, key: str, value, ttl_s: float) -> bytes:
        body = json.dumps({"exp": time.time() + ttl_s, "v": self.dumps(value)},
                          separators=(",", ":"), sort_keys=True).encode()
        mac = hmac.new(_state.mac_key, key.encode() + b"\0" + body, hashlib.sha256).hexdigest().encode()
        return mac + b"." + body

    def _open(self, key: str, raw):
        if raw is None:
            return None
        raw = raw if isinstance(raw, bytes) else str(raw).encode()
        mac, _, body = raw.partition(b".")
        good = hmac.new(_state.mac_key, key.encode() + b"\0" + body, hashlib.sha256).hexdigest().encode()
        if not hmac.compare_digest(mac, good):
            log.warning("shared cache: an entry of %s failed its check and was ignored", self.name)
            return None
        try:
            doc = json.loads(body)
            # No signed expiry (an older release's entry), or past it (written back): a miss.
            if not isinstance(doc, dict) or set(doc) != {"exp", "v"} or not float(doc["exp"]) > time.time():
                return None
            return self.loads(doc["v"])
        except Exception:  # noqa: BLE001 - an entry an older release wrote
            return None

    def get(self, key: str):
        done, out = on_valkey(self.name, key, lambda b, k: self._open(k, b.get(k)), hashed=self.hashed)
        if done and out is not None:
            return out
        return self.local.get(key)  # without Valkey; or an entry too large for it, or kept during an outage

    def set(self, key: str, value, ttl_s: float) -> None:
        def put(b, k):
            if b is self.local:
                return b.set(k, value, ttl_s)
            sealed = self._seal(k, value, ttl_s)
            if len(sealed) > MAX_VALUE_BYTES:  # kept here only: a few large entries can't fill Valkey
                self.local.set(key, value, ttl_s)
                return None
            return b.set(k, sealed, ttl_s)
        self._do(key, put)

    def delete(self, key: str) -> None:
        self.local.delete(key)  # both: this process may have filled its own during an outage
        self._do(key, lambda b, k: b.delete(k))
