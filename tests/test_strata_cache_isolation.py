"""Strata Cache under attack: the third threat-model review's findings (TM3-CACHE-1 to 13), each a
test that failed before its fix (docs/threat-model.md TM-CACHE-4, -6, -10, -11, -12).

Like tests/test_strata_cache.py (whose fixtures these use): against a real Valkey when
CP_TEST_CACHE_URL is set (CI's service: the pinned image with its default configuration; a test
that depends on deploy/aws/cache.py's settings applies them itself), else the in-process stand-in. Tests that need the real server's behaviour (memory, the
single thread, output buffers, HELLO) skip on the stand-in; the rest run on both.

  1  the TLS proxy and the server must agree on who signs in (several AUTH clauses in a HELLO,
     inline commands with quotes and escapes, the platform's own users);
  2  the memory quota counts what a command can add, not its request's bytes (SETRANGE/SETBIT/
     BITFIELD, COPY and the stores), over HTTP and TLS: a Free burst holds at most 1.5x its quota;
  3  the meter can't be steered (sampled list nodes, key names that dodge a sample);
  4  unread replies can't pile up in the server (normal clients' output buffers);
  5  an HTTP response is bounded;
  6  a key named many times in one command can't hold the single-threaded server;
  7  the proxy's commands-a-second limit holds for batches bigger than a second's worth;
  8  projects together can't take the server's last connections;
  9  no body is read before the caller is known, and no route reads an unbounded one;
  10 commands over TLS are metered, refused ones aren't;
  11 SCAN's cursor tells nothing about other tenants' keys;
  12 no master key, no cache;
  13 an over-quota project can't grow by XREADGROUP.
"""
import asyncio
import dataclasses
import importlib.util
import os
import socket
import ssl
import threading
import time
import zlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import create_app
from control_plane.models import UsageEvent
from control_plane.strata.cache import acl, backend as B, commands as C, proxy as X, routes as R, service as S
from tests.test_strata_cache import (  # noqa: F401  (fixtures)
    CACHE_PW, _client, _enable, _mail, _project, be, cache_server, capp, cc, cmd, csettings, ok, small_plan, svc,
    tls_proxy,
)

ROOT = Path(__file__).resolve().parents[1]
PID = "prj_0123456789abcdef0123"
OTHER = "prj_fedcba9876543210fedc"
MB = 1024 ** 2


# ---- helpers -----------------------------------------------------------------------------------------------

def pack(*argv) -> bytes:
    return X._pack(list(argv))


def drain(s, wait=0.5) -> bytes:
    s.settimeout(wait)
    out = b""
    try:
        while True:
            c = s.recv(65536)
            if not c:
                break
            out += c
    except (socket.timeout, ConnectionResetError, OSError):
        pass
    return out


def project_user(b, pid: str, password: str, over_quota=False) -> None:
    b.admin("ACL", "SETUSER", pid, *acl.project_rule(pid, [acl.sha256_hex(password)], over_quota=over_quota))


def raw_conn(url: str):
    from urllib.parse import urlsplit

    u = urlsplit(url)
    return socket.create_connection((u.hostname, u.port or 6379), timeout=5)


def direct_on(c, p, cidr="127.0.0.1") -> str:
    base = f"/strata/v1/projects/{p['pid']}/cache"
    assert c.post(base + "/direct:enable", headers=p["h"]).status_code == 200
    if cidr:
        assert c.put(base + "/direct/allow-list", json={"cidrs": [{"cidr": cidr}]}, headers=p["h"]).status_code == 200
    return c.post(base + "/direct/password:reveal", headers=p["h"]).json()["password"]


def tls(tp):
    ctx = ssl.create_default_context(cafile=tp["ca"])
    s = socket.create_connection(("127.0.0.1", tp["port"]), timeout=5)
    return ctx.wrap_socket(s, server_hostname="127.0.0.1")


def cache_py():
    spec = importlib.util.spec_from_file_location("cachepy", ROOT / "deploy/aws/cache.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def conf(monkeypatch, maxmemory="1gb") -> list[str]:
    for v in ("CACHE_ADMIN_PASSWORD", "CACHE_PROXY_PASSWORD", "CACHE_EXPORTER_PASSWORD"):
        monkeypatch.setenv(v, "x" * 32)
    return cache_py().conf(maxmemory).splitlines()


def held_bytes(b, pid) -> int:
    """What a project's keys take on the server (exact)."""
    return S.measure(b).get(pid, [0, 0])[1]


# ---- 1: the TLS proxy and the server agree on who signs in --------------------------------------------------

def test_hello_with_two_auth_clauses_is_refused():
    a, b = b"prj_aaaaaaaaaaaaaaaaaaaa", b"prj_bbbbbbbbbbbbbbbbbbbb"
    # The server signs in with the LAST pair (verified on 8.1.11): the proxy refuses any HELLO with two.
    assert X.credentials([b"HELLO", b"3", b"AUTH", a, b"whatever", b"AUTH", b, b"pw-of-b"]) is None
    assert X.credentials([b"hello", b"3", b"auth", a, b"x", b"Auth", b, b"y"]) is None
    # Read the way the server reads it: SETNAME's value may be the word AUTH.
    assert X.credentials([b"HELLO", b"3", b"SETNAME", b"AUTH", b"AUTH", a, b"pw"]) == (a.decode(), "pw")
    assert X.credentials([b"HELLO", b"3", b"AUTH", a]) is None          # incomplete: the server refuses it
    assert X.credentials([b"HELLO", b"3", b"AUTH", a, b"pw", b"junk"]) is None
    assert X.credentials([b"HELLO", b"3"]) is None                       # no sign-in at all


@pytest.mark.parametrize("line", [b'"AUTH" cp-admin pw\r\n', b"'auth' cp-admin pw\r\n",
                                  b'"\\x41UTH" cp-admin pw\r\n', b'"hello" 3 AUTH cp-admin pw\r\n',
                                  b"PING\r\n", b"\r\n"])
def test_inline_commands_are_refused_so_a_quoted_sign_in_is_never_missed(line):
    """The server splits inline commands with quotes and escapes (sdssplitargs): `"\\x41UTH"` is AUTH
    to it. The proxy accepts the protocol's arrays only, before and after the sign-in."""
    with pytest.raises(X.ProtocolError, match="inline"):
        X.Commands().feed(line)
    with pytest.raises(X.ProtocolError, match="inline"):
        X.Commands().feed(pack("PING") + line)
    with pytest.raises(X.ProtocolError, match="inline"):
        X.parse_first(line)


def test_a_later_sign_in_is_seen_in_any_case_and_split_anywhere():
    for name in (b"AUTH", b"auth", b"aUtH", b"HELLO", b"hElLo"):
        stream = pack("GET", "k") + pack(name, "cp-admin", "pw")
        c, names = X.Commands(), []
        for i in range(0, len(stream), 2):
            names += c.feed(stream[i:i + 2])
        assert names == [b"get", name.lower()]
        # ... and nothing of it is ever forwarded.
        assert b"cp-admin" not in b"".join(bytes(x) for x in c.segments() if not isinstance(x, X.Held))


@pytest.mark.parametrize("bad", [b"*1 \r\n$4\r\nPING\r\n", b"*1\rX$4\r\nPING\r\n", b"*+1\r\n$4\r\nPING\r\n",
                                 b"*1\r\n$ 4\r\nPING\r\n", b"*1\r\n$4\rXPING\r\n"])
def test_header_lines_are_framed_exactly_as_the_server_frames_them(bad):
    """The server reads digits up to a CR and skips two bytes; anything the proxy would read
    differently is refused, so a command can't hide in a header line."""
    with pytest.raises(X.ProtocolError):
        X.Commands().feed(bad)


def test_end_to_end_another_users_sign_in_through_my_allow_listed_project(cc, capp, tls_proxy):
    attacker = _project(cc, capp)
    victim = _project(cc, capp, email="victim@example.com", name="Victim Inc", project="victim-app")
    _enable(cc, capp, attacker)
    _enable(cc, capp, victim)
    direct_on(cc, attacker, "127.0.0.1")
    # The victim allows only its own servers' range; its password has leaked.
    v_pw = direct_on(cc, victim, "52.94.76.0/24")
    a, v = attacker["pid"], victim["pid"]
    s = tls(tls_proxy)
    s.sendall(pack("HELLO", "2", "AUTH", a, "not-even-a-password", "AUTH", v, v_pw) + pack("ACL", "WHOAMI"))
    out = drain(s)
    s.close()
    assert v.encode() not in out, "signed in as the victim from outside its allow-list"
    assert out.startswith(b"-NOAUTH"), out[:60]


def test_end_to_end_quoted_inline_auth_never_reaches_the_platform_admin_user(cc, capp, tls_proxy):
    attacker = _project(cc, capp)
    _enable(cc, capp, attacker)
    a_pw = direct_on(cc, attacker, "127.0.0.1")
    a = attacker["pid"]
    for sneak in (b'"AUTH" ', b'"\\x41UTH" ', b"auth "):
        s = tls(tls_proxy)
        s.sendall(pack("AUTH", a, a_pw))
        assert drain(s, 0.3).startswith(b"+OK")
        s.sendall(sneak + acl.ADMIN_USER.encode() + b" " + CACHE_PW.encode() + b"\r\n" + pack("ACL", "WHOAMI"))
        out = drain(s)
        s.close()
        assert acl.ADMIN_USER.encode() not in out, "signed in as cp-admin through the public proxy"
        assert b"inline" in out


@pytest.mark.parametrize("first", [("AUTH", acl.ADMIN_USER, "x"), ("AUTH", acl.PROXY_USER, "x"),
                                   ("HELLO", "2", "AUTH", acl.EXPORTER_USER, "x"), ("AUTH", "default", "x")])
def test_the_platforms_users_are_never_forwarded(cc, capp, tls_proxy, first):
    """The proxy answers a platform user's sign-in itself (and closes): had it forwarded it, the
    server would answer the PING behind it too."""
    s = tls(tls_proxy)
    s.sendall(pack(*first) + pack("PING"))
    out = drain(s, 1.0)
    s.close()
    assert out == X.REFUSED, out


# ---- 2: the quota counts what a command can add ------------------------------------------------------------

def test_setrange_burst_runs_far_past_the_free_quota(cc, capp):
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    four_mb = str(4 * MB - 1)
    burst = [["SETRANGE", f"k{i}", four_mb, "x"] for i in range(20)]   # 20 x 4 MB = 80 MB, ~700 bytes of request
    r = cc.post(f"/p/{pid}/cache/v1/pipeline", json=burst, headers=svc(p))
    assert r.status_code == 200 and all("at most" in x["error"] for x in r.json()), r.text[:300]
    for big in (["SETBIT", "b", str(8 * MB * 2), "1"], ["BITFIELD", "f", "SET", "u8", "#3000000", "1"]):
        r = cmd(cc, p, *big)
        assert r.status_code == 422 and "at most" in r.json()["error"], (big, r.text)
    b = be(capp)
    if b.real:
        held = sum(int(b.admin("MEMORY", "USAGE", f"p:{pid}:k{i}") or 0) for i in range(20))
        assert held <= 1.5 * 30 * MB, f"{held / MB:.0f} MB on the server for a 30 MB plan"
        b.admin("DEL", *[f"p:{pid}:k{i}" for i in range(20)])


def test_growth_bounds():
    big = 1 * MB
    assert C.growth(["GET", "k"], big) == 0 and C.growth(["DEL", "k"], big) == 0
    assert C.growth(["SET", "k", "v"], big) == 2 + 2 * C.OVERHEAD
    assert C.growth(["SETRANGE", "k", "1000", "xy"], big) > 1002
    assert C.growth(["SETBIT", "k", "8000", "1"], big) > 1000
    assert C.growth(["PFADD", "h", "a"], big) > 12_000
    with pytest.raises(C.Refused):
        C.growth(["SETRANGE", "k", str(big), "x"], big)
    with pytest.raises(C.Refused):
        C.growth(["SETRANGE", "k", "1e9", "x"], big)
    # Amplifying commands: sized from their sources (2x, 8x for a small compact encoding).
    sizes = {(b"p:a", "bytes"): 5 * MB, (b"p:a", "encoding"): "hashtable",
             (b"p:b", "bytes"): 1000, (b"p:b", "encoding"): "listpack"}
    assert C.sources(["COPY", "p:a", "p:x"]) == [(b"p:a", "bytes")]
    assert C.growth(["COPY", "p:a", "p:x"], big, sizes) >= 10 * MB
    assert C.growth(["SUNIONSTORE", "p:d", "p:a", "p:b"], big, sizes) >= 10 * MB + 8000
    assert C.sources(["SORT", "p:a"]) == [] and C.sources(["SORT", "p:a", "STORE", "p:d"]) == [(b"p:a", "bytes")]
    # XREADGROUP: a pending entry for each delivered entry (NOACK: none).
    x = ["XREADGROUP", "GROUP", "g", "c", "COUNT", "10", "STREAMS", "p:s", ">"]
    assert C.growth(x, big, {(b"p:s", "entries"): 1000}) >= 10 * C.PEL_BYTES
    assert C.growth(x[:4] + x[6:], big, {(b"p:s", "entries"): 1000}) >= 1000 * C.PEL_BYTES
    assert C.sources(x[:6] + ["NOACK"] + x[6:]) == []


def test_amplifying_commands_count_their_sources_over_http(cc, capp, monkeypatch):
    b = be(capp)
    if not b.real:
        pytest.skip("the stand-in has no COPY")
    small_plan(monkeypatch, cache_memory_bytes=4 * MB, cache_request_bytes=1 * MB)
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    assert ok(cc, p, "SET", "big", "v" * (MB - 100)) == "OK"        # 1 MB: a quarter of the quota
    r = cc.post(f"/p/{pid}/cache/v1/pipeline", json=[["COPY", "big", f"c{i}"] for i in range(20)], headers=svc(p))
    assert r.status_code == 507, r.text[:200]   # 20 copies are 20 MB: refused before any runs
    for i in range(20):
        cmd(cc, p, "COPY", "big", f"c{i}")
    assert held_bytes(b, pid) <= 1.5 * 4 * MB, f"{held_bytes(b, pid) / MB:.1f} MB held for a 4 MB plan"


def _tls_burst(tp, pid, pw, cmds, wait=2.0) -> bytes:
    s = tls(tp)
    s.sendall(pack("AUTH", pid, pw))
    assert drain(s, 0.3).startswith(b"+OK")
    try:
        s.sendall(b"".join(pack(*c) for c in cmds))
    except OSError:
        pass  # closed half-way (a command over the plan's size, or past the quota): what it answered counts
    out = drain(s, wait)
    s.close()
    return out


def test_a_tls_burst_holds_at_most_one_and_a_half_quotas(cc, capp, tls_proxy, monkeypatch):
    """Over TLS there is no API in front: the proxy counts what each command can add (with the HTTP
    API, in one counter), and answers a command that would go past the quota with an error in its
    place. 40 x 256 KB for a 4 MB plan: about 16 get through, then only errors."""
    small_plan(monkeypatch, cache_memory_bytes=4 * MB, cache_request_bytes=512 * 1024)
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    pw = direct_on(cc, p)
    pre = f"p:{pid}:"
    out = _tls_burst(tls_proxy, pid, pw, [["SET", f"{pre}k{i}", "v" * (256 * 1024)] for i in range(40)])
    # A command that crosses the quota half-way can't be answered in its place: the connection closes.
    assert out.count(b"OK\r\n") >= 8 and b"the project's cache is full" in out, out[:300]
    assert held_bytes(be(capp), pid) <= 1.5 * 4 * MB
    # Full: a write is answered with the error in its place; a read still works.
    out = _tls_burst(tls_proxy, pid, pw, [["SET", f"{pre}x", "1"], ["GET", f"{pre}k0"], ["DEL", f"{pre}nope"]])
    assert b"strata-cache: the project's cache is full" in out and out.endswith(b":0\r\n"), out[:200]
    assert held_bytes(be(capp), pid) <= 1.5 * 4 * MB
    # Reads and deletes still work, and the HTTP API sees the same count.
    assert cmd(cc, p, "SET", "more", "x" * 300_000).status_code == 507
    assert ok(cc, p, "GET", "k0") == "v" * (256 * 1024)
    # A value over the plan's size: the connection closes before it reaches the server.
    out = _tls_burst(tls_proxy, pid, pw, [["SET", f"{pre}huge", "v" * (600 * 1024)]], wait=1.0)
    assert b"over this plan" in out and ok(cc, p, "EXISTS", "huge") == 0


def test_tls_amplifying_and_sized_commands_are_checked_whole(cc, capp, tls_proxy, monkeypatch):
    small_plan(monkeypatch, cache_memory_bytes=4 * MB, cache_request_bytes=1 * MB)
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    pw = direct_on(cc, p)
    pre = f"p:{pid}:"
    # SETRANGE past the plan's value size: answered in its place, the replies around it in order.
    out = _tls_burst(tls_proxy, pid, pw, [["PING"], ["SETRANGE", f"{pre}r", str(4 * MB), "x"], ["PING"]])
    assert out.index(b"PONG") < out.index(b"strata-cache: that would make a value of") < out.rindex(b"PONG"), out
    assert out.endswith(b"PONG\r\n")
    # The same key twice in a set operation: refused whole (CPU, finding 6), over TLS too.
    out = _tls_burst(tls_proxy, pid, pw, [["SUNIONSTORE", f"{pre}d"] + [f"{pre}s"] * 3, ["PING"]])
    assert b"the same key twice" in out and out.endswith(b"PONG\r\n"), out[:200]
    if not be(capp).real:
        return
    # COPY of a 1 MB value: sized by the proxy (MEMORY USAGE of the source), 2 MB each.
    assert ok(cc, p, "SET", "big", "v" * (MB - 100)) == "OK"
    out = _tls_burst(tls_proxy, pid, pw, [["COPY", f"{pre}big", f"{pre}c{i}"] for i in range(10)])
    assert b"cache is full" in out
    assert held_bytes(be(capp), pid) <= 1.5 * 4 * MB, f"{held_bytes(be(capp), pid) / MB:.1f} MB"
    # A source of another project's isn't sized (nothing is learnt about it): the server refuses it.
    out = _tls_burst(tls_proxy, pid, pw, [["COPY", f"p:{OTHER}:x", f"{pre}y"]], wait=1.0)
    assert b"NOPERM" in out or b"No permissions" in out


# ---- 3: the meter can't be steered ----------------------------------------------------------------------

def test_a_list_with_small_head_nodes_is_measured_far_below_its_size(capp):
    b = be(capp)
    if not b.real:
        pytest.skip("the stand-in's MEMORY USAGE is exact")
    key = f"p:{PID}:q"
    try:
        b.admin("RPUSH", key, *(["m" * 1000] * 60))
        b.admin("RPUSH", key, *(["B" * (1024 * 1024)] * 40))
        real = int(b.admin("MEMORY", "USAGE", key, "SAMPLES", "0"))
        est = S.measure(b).get(PID, [0, 0])[1]
        assert est >= real / 2, f"meter saw {est / 2**20:.1f} MB of {real / 2**20:.1f} MB"
    finally:
        b.admin("DEL", key)


def test_big_keys_named_to_dodge_the_sample_are_never_counted(monkeypatch):
    f = B.Fake("pw")
    pre = acl.prefix(PID)
    for i in range(S.EXACT_KEYS + 50):                    # small keys, scanned first by the stand-in
        f.admin("SET", f"{pre}a{i:06d}", "x")
    big, n = [], 0
    while len(big) < 20:                                   # names a crc32 1-in-16 sample never picks
        name = f"{pre}z{n:06d}"
        n += 1
        if zlib.crc32(name.encode()) % S.SAMPLE_EVERY != 0:
            big.append(name)
    for name in big:
        f.admin("SET", name, "B" * 1_000_000)
    real = sum(f.admin("MEMORY", "USAGE", k) for k in [k.decode() for k in f.data])
    est = S.measure(f)[PID][1]
    assert est >= real / 2, f"meter saw {est / 1e6:.1f} MB of {real / 1e6:.1f} MB"


def test_the_meter_on_the_server_measures_every_key_exactly(capp):
    """On the server itself: big keys behind thousands of small ones, and aggregates whose first
    elements are small, are all counted (a script measures each key with SAMPLES 0)."""
    b = be(capp)
    if not b.real:
        pytest.skip("the meter's script runs on the server")
    pre = acl.prefix(PID)
    try:
        for i in range(0, 2100, 500):
            b.admin("MSET", *[x for j in range(i, min(i + 500, 2100)) for x in (f"{pre}a{j:06d}", "x")])
        for j in range(10):
            b.admin("SET", f"{pre}z{j}", "B" * 1_000_000)
        b.admin("HSET", f"{pre}h", *[x for j in range(200) for x in (f"f{j}", "s" if j < 10 else "L" * 10_000)])
        real = sum(int(b.admin("MEMORY", "USAGE", k, "SAMPLES", "0")) for k in
                   [f"{pre}a{j:06d}" for j in range(2100)] + [f"{pre}z{j}" for j in range(10)] + [f"{pre}h"])
        n, est = S.measure(b)[PID]
        assert n == 2111 and est == real, (n, est, real)
    finally:
        for i in range(0, 2100, 500):
            b.admin("DEL", *[f"{pre}a{j:06d}" for j in range(i, min(i + 500, 2100))])
        b.admin("DEL", *[f"{pre}z{j}" for j in range(10)], f"{pre}h")


# ---- 4: unread replies ------------------------------------------------------------------------------------

def test_the_config_bounds_normal_clients_output_buffers(monkeypatch):
    lines = conf(monkeypatch)
    assert "client-output-buffer-limit normal 64mb 32mb 60" in lines
    clients = next(x for x in lines if x.startswith("maxmemory-clients "))
    assert clients == "maxmemory-clients 128mb"
    assert "maxmemory-clients 32mb" in conf(monkeypatch, "128mb")
    # No value beyond the largest plan's request (SETRANGE, APPEND and the like included).
    from control_plane import plans as P

    biggest = max(p.cache_request_bytes for p in P.PLANS.values())
    assert f"proto-max-bulk-len {biggest // MB}mb" in lines
    # The memory limit leaves room above maxmemory (k8s/cache.yaml via deploy.sh: 1 GB in 1536 Mi).
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    assert "STRATA_CACHE_MAXMEMORY_STAGING=1gb" in sh and "lim=1536Mi" in sh


def test_unread_replies_pile_up_in_the_shared_server(capp, monkeypatch):
    b = be(capp)
    if not b.real:
        pytest.skip("needs the real server")
    pw = "tm3-output-buffer-" + "p" * 20
    pid = "prj_0123456789abcdef0124"
    project_user(b, pid, pw)
    key = f"p:{pid}:big"
    b.admin("SETRANGE", key, str(4 * 1024 * 1024 - 1), "x")
    # The limits are the server's configuration (deploy/aws/cache.py): CI's Valkey service runs the
    # image's defaults, so the rendered settings are applied here and restored after.
    rendered = [ln for ln in conf(monkeypatch, "1gb")
                if ln.startswith(("client-output-buffer-limit normal", "maxmemory-clients"))]
    assert any(v.startswith("client-output-buffer-limit") for v in rendered), "cache.py renders no normal limit"
    saved = {k: b.admin("CONFIG", "GET", k) for k in ("client-output-buffer-limit", "maxmemory-clients")}
    for v in rendered:
        name, value = v.split(None, 1)
        b.admin("CONFIG", "SET", name, value)
    s = raw_conn(os.environ["CP_TEST_CACHE_URL"])
    try:
        s.sendall(pack("AUTH", pid, pw))
        drain(s, 0.3)
        s.sendall(pack("CLIENT", "SETNAME", "tm3hog") + pack("GET", key) * 40)   # 160 MB of replies, never read
        time.sleep(2)
        lines = [ln for ln in b.admin("CLIENT", "LIST").decode().splitlines() if "name=tm3hog" in ln]
        omem = int(next(x for x in lines[0].split() if x.startswith("omem="))[5:]) if lines else 0
        assert omem <= 64 * 1024 * 1024, f"one tenant connection holds {omem / 2**20:.0f} MB of the shared server"
    finally:
        s.close()
        b.admin("DEL", key)
        b.admin("ACL", "DELUSER", pid)
        for name, got in saved.items():  # [name, value] as the server reported them
            vals = [x.decode() if isinstance(x, bytes) else str(x) for x in (got or [])]
            if len(vals) >= 2:
                b.admin("CONFIG", "SET", name, vals[1])


# ---- 5: an HTTP response is bounded -------------------------------------------------------------------------

def test_a_small_pipeline_returns_a_huge_response(cc, capp):
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    b = be(capp)
    b.admin("SET", f"p:{pid}:big", "v" * (4 * 1024 * 1024))   # 4 MB: well within the Free plan's 30 MB
    try:
        r = cc.post(f"/p/{pid}/cache/v1/pipeline", json=[["GET", "big"]] * 16, headers=svc(p))  # ~300 bytes
        size, sent = len(r.content), len(r.request.content)
        built = r.status_code == 200 and size > 32 * 1024 * 1024
        assert not built, f"{size / 2**20:.0f} MB response built in the API for a {sent}-byte request"
        assert r.status_code == 413 and "the commands ran" in r.json()["error"], r.text[:200]
        # Within the cap: answered (and base64 that would cross it is refused all the same).
        r = cc.post(f"/p/{pid}/cache/v1/pipeline", json=[["GET", "big"]] * 5, headers=svc(p))
        assert r.status_code == 200 and len(r.json()) == 5
        r = cc.post(f"/p/{pid}/cache/v1/pipeline", json=[["GET", "big"]] * 7,
                    headers={**svc(p), "Upstash-Encoding": "base64"})
        assert r.status_code == 413
    finally:
        b.admin("DEL", f"p:{pid}:big")
    assert R.response_cap({"memory_bytes": 30 * MB}) == 30 * MB
    assert R.response_cap({"memory_bytes": 1024 ** 3}) == 32 * MB


# ---- 6: one command can't hold the server ------------------------------------------------------------------

def test_one_http_command_blocks_every_tenant(cc, capp):
    b = be(capp)
    if not b.real:
        pytest.skip("needs the real (single-threaded) server")
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    for i in range(0, 100_000, 25_000):   # 100k members (~2 MB), four requests well under 1 MB
        r = cc.post(f"/p/{pid}/cache/v1", json=["SADD", "s"] + [str(j) for j in range(i, i + 25_000)], headers=svc(p))
        assert r.status_code == 200, r.text
    worst = []

    def ping():
        import valkey

        s = capp.state.platform.settings
        c = valkey.Valkey.from_url(s.strata_cache_url, username="cp-admin", password=s.strata_cache_password,
                                   socket_timeout=120)
        time.sleep(0.3)
        t = time.monotonic()
        c.ping()
        worst.append(time.monotonic() - t)

    th = threading.Thread(target=ping)
    th.start()
    r = cc.post(f"/p/{pid}/cache/v1", json=["SUNIONSTORE", "d"] + ["s"] * 1000, headers=svc(p))  # ~5 KB request
    th.join(120)
    try:
        assert worst and worst[0] < 1.0, f"another client's PING waited {worst[0] if worst else '>120'} s"
        assert r.status_code == 422 and ("the same key twice" in r.json()["error"] or "at most 64 keys" in r.json()["error"])
        r = cc.post(f"/p/{pid}/cache/v1", json=["SUNIONSTORE", "d"] + ["s"] * 10, headers=svc(p))
        assert r.status_code == 422 and "the same key twice" in r.json()["error"]
    finally:
        b.admin("DEL", f"p:{pid}:s", f"p:{pid}:d")


def test_keys_per_command_and_repeated_keys_are_refused(cc, capp):
    p = _project(cc, capp)
    _enable(cc, capp, p)
    for argv, why in ((["SUNION"] + ["s"] * 2, "same key twice"), (["ZUNIONSTORE", "d", "2", "a", "a"], "same key"),
                      (["MGET", "a", "b", "a"], "same key"), (["SINTER"] + [f"k{i}" for i in range(65)], "at most 64"),
                      (["DEL"] + [f"k{i}" for i in range(1001)], "at most 1,000"),
                      (["PFCOUNT"] + ["h"] * 2, "same key")):
        r = cmd(cc, p, *argv)
        assert r.status_code == 422 and why in r.json()["error"], (argv[:3], r.text)
    # Legitimate repeats still run: a destination that is also a source, a rotation, 1,000 keys.
    assert cmd(cc, p, "DEL", *[f"k{i}" for i in range(1000)]).status_code == 200
    for argv in (["SUNIONSTORE", "a", "a", "b"], ["LMOVE", "q", "q", "LEFT", "RIGHT"], ["RENAMENX", "x", "x"]):
        C.check_keys(argv)


# ---- 7: the proxy's commands-a-second limit --------------------------------------------------------------

def test_batches_bigger_than_the_limit_are_never_throttled():
    m = X.Meter(up=None)

    async def go():
        pid, limit = "prj_0123456789abcdef0123", 1000
        await asyncio.wait_for(m.take(pid, 10 * limit, limit), 5)
        try:
            await asyncio.wait_for(m.take(pid, 10 * limit, limit), 0.5)
            return True     # admitted at once: 20x the limit within half a second
        except asyncio.TimeoutError:
            return False

    assert asyncio.run(go()) is False, "a second 10x-limit batch went through immediately"


def test_an_oversized_batch_is_paid_off_a_limits_worth_a_second():
    """What a batch is over the limit carries into the next seconds (a limit's worth each); the
    project's next batch goes once it is paid off, not before, and not never."""
    class Counters:  # the cache's per-second counters, as the proxy's flush sees them
        def __init__(self):
            self.n = {}

        async def call(self, *argv):
            if argv[0] == "INCRBY":
                self.n[argv[1]] = self.n.get(argv[1], 0) + int(argv[2])
                return self.n[argv[1]]
            return 1

    m = X.Meter(up=Counters())

    async def flusher():
        while True:
            await asyncio.sleep(X.FLUSH_EVERY_S)
            await m.flush()

    async def go():
        f = asyncio.ensure_future(flusher())
        pid, limit = PID, 100
        await m.take(pid, 250, limit)               # 100 this second, 150 carried: two more seconds
        t = time.monotonic()
        await asyncio.wait_for(m.take(pid, 1, limit), 5)
        waited = time.monotonic() - t
        f.cancel()
        await m.flush()
        per_second = [v for k, v in m.up.n.items() if k.startswith("_cp:ops:")]
        return waited, per_second

    waited, per_second = asyncio.run(go())
    assert 0.9 <= waited <= 3.5, waited
    # Every command counted once; a second's counter holds about the limit (a flush lands in the
    # second it runs in, so one at a boundary may carry the end of the second before).
    assert sum(per_second) == 251 and max(per_second) <= 2 * 100 + 1, per_second


# ---- 8: a budget for every project together ----------------------------------------------------------------

class _W:
    def get_extra_info(self, k):
        return ("203.0.113.9", 5000) if k == "peername" else None

    def write(self, b):
        pass

    async def drain(self):
        pass

    def close(self):
        pass


def _flood(maxclients: int, entry_extra: dict, replicas=1) -> int:
    projects = [f"prj_{i:020x}" for i in range(5)]

    class Up:
        opened = 0

        async def call(self, *argv):
            if argv[0] != "HGETALL":
                return 0
            pid = argv[1].rsplit(":", 1)[1]
            out = [b"project", pid.encode(), b"on", b"1", b"cidrs", b'["203.0.113.0/24"]',
                   b"connections", b"1000", b"ops_per_s", b"10000"]
            for k, v in entry_extra.items():
                out += [k.encode(), str(v).encode()]
            return out

        async def open(self):
            Up.opened += 1
            return asyncio.StreamReader(), _W()   # the cache side never answers: the connection just stays

    async def go():
        px = X.Proxy(Up(), replicas=replicas)
        tasks = []
        for pid in projects:
            for _ in range(1000):
                r = asyncio.StreamReader()
                r.feed_data(X._pack(["AUTH", pid, "pw"]))
                tasks.append(asyncio.ensure_future(px.handle(r, _W())))
        await asyncio.sleep(1.0)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        return Up.opened

    return asyncio.run(go())


def test_a_cancelled_connection_ends_even_as_its_sign_in_arrives(monkeypatch):
    # Python 3.11's asyncio.wait_for swallows a cancellation that lands as the read it wraps
    # completes; the connection then went on to its pipe and waited forever (a hung CI shard).
    monkeypatch.delenv("CP_STRATA_CACHE_PROXY_MAX_UPSTREAM", raising=False)
    pid = f"prj_{0:020x}"

    class Up:
        async def call(self, *argv):
            if argv[0] != "HGETALL":
                return 0
            return [b"project", pid.encode(), b"on", b"1", b"cidrs", b'["203.0.113.0/24"]',
                    b"connections", b"1000", b"ops_per_s", b"10000", b"memory", str(30 * MB).encode()]

        async def open(self):
            return asyncio.StreamReader(), _W()

    async def go():
        px = X.Proxy(Up())
        stuck = 0
        for _ in range(50):
            r = asyncio.StreamReader()
            t = asyncio.ensure_future(px.handle(r, _W()))
            await asyncio.sleep(0)               # the connection is waiting for its sign-in
            r.feed_data(X._pack(["AUTH", pid, "pw"]))
            await asyncio.sleep(0)
            t.cancel()                           # and is cancelled the moment it arrives
            done, _ = await asyncio.wait([t], timeout=1)
            if not done:
                stuck += 1
                r.feed_eof()
                await asyncio.wait([t], timeout=1)
        rest = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
        for t in rest:
            t.cancel()
        await asyncio.gather(*rest, return_exceptions=True)
        return stuck, px.upstream, sum(px.conns.values()), len(rest)

    stuck, upstream, conns, leftover = asyncio.run(go())
    assert stuck == 0, f"{stuck} of 50 cancelled connections kept running"
    assert (upstream, conns) == (0, 0)
    assert leftover == 0, f"{leftover} tasks outlived their connections"


def test_many_projects_fill_the_servers_connection_slots(monkeypatch):
    lines = conf(monkeypatch)
    maxclients = int(next(ln.split()[1] for ln in lines if ln.startswith("maxclients ")))
    monkeypatch.delenv("CP_STRATA_CACHE_PROXY_MAX_UPSTREAM", raising=False)
    opened = _flood(maxclients, {"memory": 30 * MB, "used": 0, "max_value": MB})
    assert opened < maxclients - 100, f"{opened} upstream connections for maxclients {maxclients}"
    assert opened == X.MAX_UPSTREAM
    # The default, deploy/aws/cache.py's reserve and the manifest agree.
    mod = cache_py()
    assert X.MAX_UPSTREAM == mod.PROXY_MAX_UPSTREAM == mod.MAXCLIENTS - mod.PLATFORM_RESERVE
    assert mod.PLATFORM_RESERVE >= 5 * 2 * 64 + 10   # five control-plane processes' two pools, and the rest
    assert '{name: CP_STRATA_CACHE_PROXY_MAX_UPSTREAM, value: "3000"}' in (ROOT / "deploy/aws/k8s/cache.yaml").read_text()
    # Shared by the replicas.
    assert _flood(maxclients, {"memory": 30 * MB}, replicas=2) == X.MAX_UPSTREAM // 2


# ---- 9: no body before the caller, none unbounded ------------------------------------------------------------

def _asgi_post(app, path: str, total: int, headers=()) -> dict:
    chunk = b"[" + b" " * (1024 * 1024 - 1)
    state = {"sent": 0, "status": None}

    async def receive():
        if state["sent"] >= total:
            await asyncio.sleep(3600)
        state["sent"] += len(chunk)
        return {"type": "http.request", "body": chunk, "more_body": state["sent"] < total}

    async def send(msg):
        if msg["type"] == "http.response.start":
            state["status"] = msg["status"]

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "server": ("testserver", 80), "client": ("203.0.113.9", 1234),
             "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"), *headers]}
    asyncio.run(asyncio.wait_for(app(scope, receive, send), 30))
    return state


def test_an_unauthenticated_body_is_read_in_full(cc, capp):
    p = _project(cc, capp)
    _enable(cc, capp, p)
    state = _asgi_post(capp, f"/p/{p['pid']}/cache/v1", 20 * MB)   # no credential
    assert state["status"] in (401, 403, 413), state
    assert state["sent"] <= 1024 * 1024, f"read {state['sent'] / 2**20:.0f} MB before refusing an anonymous request"
    # With the key, the body is read up to the plan's size (1 MB on Free), not further.
    state = _asgi_post(capp, f"/p/{p['pid']}/cache/v1", 20 * MB,
                       headers=[(b"authorization", ("Bearer " + p["api"]["service_role_key"]).encode())])
    assert state["status"] == 413 and state["sent"] <= 2 * MB, state


def test_no_route_reads_a_body_past_the_app_wide_limit(settings, monkeypatch):
    from control_plane.bodylimit import BodyLimit

    app = create_app(dataclasses.replace(settings, max_body_bytes=2 * MB))
    # Declared too large: refused before a byte is read. Chunked: refused as it passes the limit.
    state = _asgi_post(app, "/v1/tenants", 10 * MB, headers=[(b"content-length", str(10 * MB).encode())])
    assert state == {"sent": 0, "status": 413}
    state = _asgi_post(app, "/v1/oauth/token", 10 * MB)
    assert state["status"] == 413 and state["sent"] <= 3 * MB, state
    # Storage's uploads may be as large as an object.
    from control_plane.strata.dataplane import MAX_OBJECT_BYTES

    lim = BodyLimit(None, default=16 * MB)
    assert lim.limit_for("PUT", "/p/prj_x/storage/v1/object/b/k.bin") == MAX_OBJECT_BYTES + 64 * 1024
    assert lim.limit_for("POST", "/p/prj_x/storage/v1/object/b/k.bin") == MAX_OBJECT_BYTES + 64 * 1024
    assert lim.limit_for("POST", "/p/prj_x/rest/v1/t") == lim.limit_for("POST", "/v1/projects") == 16 * MB
    monkeypatch.setenv("CP_MAX_BODY_BYTES", str(3 * MB))
    from control_plane.config import Settings

    assert Settings.from_env().max_body_bytes == 3 * MB and Settings().max_body_bytes == 16 * MB


def test_a_storage_upload_larger_than_the_app_wide_limit_still_works(settings):
    from tests.test_strata import MERCURY_URL, account, org, run

    if not MERCURY_URL:
        pytest.skip("needs a real Postgres engine (CP_TEST_MERCURY_URL)")
    app = create_app(dataclasses.replace(settings, strata_show_links=True, max_body_bytes=2 * MB))
    with TestClient(app) as c:
        s = account(c)
        _, t, h = org(c, s)
        run(app, 5)
        r = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "uploads"}, headers=h)
        pid = r.json()["operation"]["project_id"]
        run(app)
        key = c.get(f"/strata/v1/projects/{pid}/api", headers=h).json()["service_role_key"]
        sh = {"apikey": key, "Authorization": "Bearer " + key}
        assert c.post(f"/p/{pid}/storage/v1/bucket", json={"name": "files"}, headers=sh).status_code in (200, 201)
        body = os.urandom(5 * MB)
        r = c.post(f"/p/{pid}/storage/v1/object/files/big.bin", content=body,
                   headers={**sh, "Content-Type": "application/octet-stream"})
        assert r.status_code == 200, r.text[:200]
        assert c.get(f"/p/{pid}/storage/v1/object/files/big.bin", headers=sh).content == body
        r = c.post(f"/p/{pid}/storage/v1/object/files/form.bin", headers=sh, files={"": ("form.bin", body)})
        assert r.status_code == 200, r.text[:200]
        # Anything else that large is refused by the app-wide limit.
        r = c.post(f"/p/{pid}/rest/v1/anything", content=b"[" + b" " * (3 * MB) + b"]",
                   headers={**sh, "Content-Type": "application/json"})
        assert r.status_code == 413


# ---- 10: usage -------------------------------------------------------------------------------------------

def _commands_metered(capp, pid) -> float:
    with capp.state.platform.sessions() as db:
        return sum(e.quantity for e in db.scalars(select(UsageEvent).where(
            UsageEvent.project_id == pid, UsageEvent.service == "cache", UsageEvent.unit == "cache.commands")))


def test_tls_commands_reach_the_usage_ledger(cc, capp, tls_proxy):
    from control_plane import clock

    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    pw = direct_on(cc, p, "127.0.0.1")
    S.meter_pass(capp.state.platform)          # a first reading
    r = _client(tls_proxy, pid, pw)
    for i in range(40):
        r.set(f"p:{pid}:k{i}", "v")
    r.close()
    time.sleep(0.5)                            # the proxy's counter flush
    clock.advance(60)
    S.meter_pass(capp.state.platform)
    n = _commands_metered(capp, pid)
    assert n >= 40, f"{n} commands metered for 40 run over TLS"


def test_refused_commands_are_not_billed(cc, capp, monkeypatch):
    from control_plane import clock

    small_plan(monkeypatch, cache_ops_per_s=5, cache_memory_bytes=200_000)
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    S.meter_pass(capp.state.platform)
    r = cc.post(f"/p/{pid}/cache/v1/pipeline", json=[["PING"]] * 10, headers=svc(p))
    assert r.status_code == 429
    time.sleep(1.1)
    r = cmd(cc, p, "SET", "big", "x" * 250_000)
    assert r.status_code == 507, r.text
    time.sleep(1.1)
    assert ok(cc, p, "PING") == "PONG"
    clock.advance(60)
    S.meter_pass(capp.state.platform)
    n = _commands_metered(capp, pid)
    assert n <= 2, f"{n} commands billed: the refused ones were counted"


# ---- 11: SCAN --------------------------------------------------------------------------------------------

def test_scan_cursor_reveals_other_tenants_keys(cc, capp):
    p = _project(cc, capp)
    _enable(cc, capp, p)
    b = be(capp)
    others = [f"p:{OTHER}:k{i}" for i in range(3000)]
    for i in range(0, len(others), 500):
        b.admin("MSET", *[x for k in others[i:i + 500] for x in (k, "1")])
    try:
        cursor, keys = ok(cc, p, "SCAN", "0", "COUNT", "10")
        assert keys == [] and str(cursor) == "0", f"empty project got cursor {cursor}: other tenants' keys exist"
    finally:
        for i in range(0, len(others), 500):
            b.admin("DEL", *others[i:i + 500])


def test_scan_pages_with_a_sealed_cursor(cc, capp, monkeypatch):
    monkeypatch.setattr(R, "SCAN_STEPS", 1)
    monkeypatch.setattr(R, "SCAN_STEP", 50)
    p = _project(cc, capp)
    q = _project(cc, capp, email="other@example.com", name="Other Org", project="other-app")
    _enable(cc, capp, p)
    _enable(cc, capp, q)
    pid = p["pid"]
    mine = {f"k{i}" for i in range(300)}
    assert cc.post(f"/p/{pid}/cache/v1", json=["MSET"] + [x for k in sorted(mine) for x in (k, "1")],
                   headers=svc(p)).status_code == 200
    seen, cursor, pages, sealed = [], "0", 0, None
    while True:
        cursor, keys = ok(cc, p, "SCAN", cursor, "COUNT", "20")
        seen += keys
        pages += 1
        if cursor == "0":
            break
        assert not cursor.isdigit() and len(cursor) == 32, cursor   # opaque, never the server's position
        sealed = sealed or cursor
        assert pages < 100
    assert set(seen) == mine and pages > 1
    # Sealed for this project: another project can't use it, and a changed one is refused.
    for bad in (sealed, sealed[:-2] + ("AA" if not sealed.endswith("AA") else "BB"), "12345", "not-a-cursor"):
        who = q if bad == sealed else p
        r = cmd(cc, who, "SCAN", bad)
        assert r.status_code == 400 and "invalid cursor" in r.json()["error"], (bad, r.text)


# ---- 12: no master key, no cache ---------------------------------------------------------------------------

def test_empty_master_key_gives_a_public_password(settings):
    with pytest.raises(ValueError):
        acl.internal_password("", "prj_0123456789abcdef0123", 1)
    with pytest.raises(ValueError, match="CP_MASTER_KEY"):
        create_app(dataclasses.replace(settings, strata_cache=True, master_key=""))
    create_app(dataclasses.replace(settings, strata_cache=False, master_key="")).state.close()


# ---- 13: over quota means no growth ------------------------------------------------------------------------

def test_xreadgroup_is_allowed_over_quota():
    rule = acl.project_rule(PID, ["a" * 64], over_quota=True)
    assert "+xreadgroup" not in rule
    assert C.growing("xreadgroup")


def test_over_quota_user_grows_a_stream_on_the_server(capp):
    b = be(capp)
    if not b.real:
        pytest.skip("needs the real server")
    pid = "prj_0123456789abcdef0125"
    pw = "tm3-over-quota-" + "q" * 24
    key = f"p:{pid}:s"
    b.admin("XADD", key, "*", "f", "v")
    b.admin("XGROUP", "CREATE", key, "g", "0")
    project_user(b, pid, pw, over_quota=True)
    try:
        before = int(b.admin("MEMORY", "USAGE", key, "SAMPLES", "0"))
        b.as_user(pid, pw, [["XREADGROUP", "GROUP", "g", f"c{i}" + "x" * (1024 * 1024), "COUNT", "1",
                             "STREAMS", key, "0"] for i in range(10)])
        after = int(b.admin("MEMORY", "USAGE", key, "SAMPLES", "0"))
        assert after - before < 1024 * 1024, f"over quota, the project still added {(after - before) / 2**20:.0f} MB"
    finally:
        b.admin("DEL", key)
        b.admin("ACL", "DELUSER", pid)


# ---- the isolation canary over TLS ----------------------------------------------------------------------------

@pytest.fixture
def tls_canary(capp, cc, tls_proxy, monkeypatch):
    from control_plane import clock, isolation_canary as IC

    platform = capp.state.platform
    platform.settings = dataclasses.replace(platform.settings, strata_cache_ca=Path(tls_proxy["ca"]).read_text())
    monkeypatch.setenv(IC.CACHE_CIDRS_ENV, "127.0.0.1")
    monkeypatch.setenv(IC.CACHE_ADDR_ENV, f"127.0.0.1:{tls_proxy['port']}")

    def tick():
        capp.state.controller.run_until_idle(200)
        clock.advance(2)

    api = IC.Api(cc, sleep=lambda s: None, patience_s=0)
    creds = IC.setup(api, None, accounts=lambda e, p: IC.ensure_account(platform.sessions, e, p), tick=tick,
                     log=lambda s: None)
    return IC, api, creds


def test_the_isolation_canary_probes_the_tls_proxy(tls_canary):
    IC, api, creds = tls_canary
    assert all(t["cache_tls"]["password"] for t in creds["tenants"].values())
    rep = IC.run(api, creds)
    assert rep.passed, rep.lines()
    names = {o.probe for o in rep.outcomes if o.surface == IC.CACHE_TLS}
    assert names == {"cache.tls.second_auth", "cache.tls.hello_two_auth", "cache.tls.inline_auth",
                     "cache.tls.platform_user"}
    assert all(c[IC.CACHE_TLS] for c in rep.controls.values()), rep.controls
    # Set up again with these credentials: the password still works, so it is kept.
    again = IC.setup(api, creds, accounts=lambda e, p: None, tick=lambda: None, log=lambda s: None)
    assert again["tenants"]["a"]["cache_tls"] == creds["tenants"]["a"]["cache_tls"]


def test_a_tls_sign_in_hole_is_a_breach(tls_canary, capp, monkeypatch):
    IC, api, creds = tls_canary
    # A proxy that judges the FIRST of several AUTH clauses (as it once did), and one that misses a
    # later sign-in: each is a breach the canary reports.
    first = X.credentials

    def old_credentials(argv):
        if argv and argv[0].lower() == b"hello":
            up = [a.lower() for a in argv]
            i = up.index(b"auth") if b"auth" in up else -1
            return (argv[i + 1].decode(), argv[i + 2].decode()) if 0 <= i < len(argv) - 2 else None
        return first(argv)

    feed = X.Commands.feed
    monkeypatch.setattr(X, "credentials", old_credentials)
    monkeypatch.setattr(X.Commands, "feed", lambda self, data: [n for n in feed(self, data)
                                                                if n not in (b"auth", b"hello")])
    monkeypatch.setattr(X.Commands, "_begin", lambda self, raw, name: (setattr(self, "mode", "stream"),
                                                                         self._emit(self.cmd), self.cmd.clear()))
    rep = IC.run(api, creds)
    got = {o.probe for o in rep.breaches}
    assert "cache.tls.second_auth" in got, rep.lines()
    if be(capp).real:  # the stand-in's server speaks no HELLO
        assert "cache.tls.hello_two_auth" in got, rep.lines()


def test_threat_model_rows_name_these_tests():
    doc = (ROOT / "docs/threat-model.md").read_text()
    here = Path(__file__).read_text()
    for t in ("test_hello_with_two_auth_clauses_is_refused", "test_a_tls_burst_holds_at_most_one_and_a_half_quotas",
              "test_scan_cursor_reveals_other_tenants_keys", "test_empty_master_key_gives_a_public_password"):
        assert f"`{t}`" in doc and f"def {t}(" in here, t
