"""Strata Cache (control_plane/strata/cache; docs/strata.md, "Cache"; TM-CACHE-* in docs/threat-model.md).

Against a real Valkey when CP_TEST_CACHE_URL is set (CI's service, the same pinned image the
cluster runs; CP_TEST_CACHE_PASSWORD is the `cp-admin` password the tests sign in with, and the
tests make that user through the default user if it doesn't exist yet), else against the in-process
stand-in (backend.Fake), which checks key patterns and the command allow-list the same way. The
tests only ever touch the cache's own prefixes (`p:prj_*`, `_cp:*`), and the ACL users they make.

Covered: the ACL rules and the HTTP API's command table (allow-list, prefixes), the server's own
enforcement of each project's user (including the verified fact that SCAN ignores key patterns),
the HTTP API (Upstash format, pipeline, transaction, base64), service_role-only access, isolation
between two projects, the memory quota, request-size and command-rate limits, plan limits,
enable/disable, pause and restore, transfer, project delete and offboarding, direct access (reveal
and rotate, audited; the allow-list), the TLS proxy end to end, the meter, access rules, the
isolation canary's cache probes and controls, metrics, alerts and the deploy pieces."""
import asyncio
import dataclasses
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app, metrics
from control_plane import plans as P
from control_plane.models import AuditEvent, Operation, Project, StrataCache
from control_plane.strata.cache import acl, backend as B, commands as C, proxy as X, service as S
from tests.conftest import ADMIN, auth
from tests.test_strata import account, org, run

ROOT = Path(__file__).resolve().parents[1]
CACHE_URL = os.environ.get("CP_TEST_CACHE_URL", "").strip()
CACHE_PW = os.environ.get("CP_TEST_CACHE_PASSWORD", "") or "cache-tests-only"
HOST = "cache.example.test"


# ---- set-up ------------------------------------------------------------------------------------------------

@pytest.fixture(scope="session")
def cache_server():
    """(url, cp-admin password) of the real Valkey, or None for the in-process stand-in."""
    if not CACHE_URL:
        return None
    import valkey

    try:
        valkey.Valkey.from_url(CACHE_URL, username=acl.ADMIN_USER, password=CACHE_PW).ping()
    except (valkey.exceptions.AuthenticationError, valkey.exceptions.ResponseError):
        # CI's service: only the default user (on, no password). Make the control plane's user.
        valkey.Valkey.from_url(CACHE_URL).execute_command(
            "ACL", "SETUSER", acl.ADMIN_USER, "reset", "on", "#" + hashlib.sha256(CACHE_PW.encode()).hexdigest(),
            "~*", "&*", "+@all")
    return CACHE_URL, CACHE_PW


@pytest.fixture
def csettings(settings, cache_server, tmp_path):
    url, pw = cache_server or ("", "")
    # A file database (as the inactivity tests use: the pause's backup step), and captured mail.
    db = settings.database_url if settings.database_url != "sqlite://" else f"sqlite:///{tmp_path / 'cp.db'}"
    return dataclasses.replace(settings, database_url=db, strata_show_links=True, strata_cache=True,
                               strata_cache_host=HOST, strata_cache_url=url, strata_cache_password=pw,
                               metrics_token="mt", smtp_host="relay.test", mail_mode="capture",
                               public_url="https://strata.example")


@pytest.fixture(autouse=True)
def _mail(monkeypatch):
    import control_plane.mail as mail

    monkeypatch.setattr(mail, "send", lambda settings, msg: None)


def _cleanup(app):
    """The real server outlives the test: its projects' keys and users go."""
    platform = app.state.platform
    b = getattr(platform, "strata_cache_backend", None)
    if b is None:
        return
    if b.real:
        for pid in getattr(app.state, "cache_test_pids", []):
            S.delete_everything(b, pid)
    b.close()


@pytest.fixture
def capp(csettings):
    app = create_app(csettings)
    yield app
    _cleanup(app)


@pytest.fixture
def cc(capp):
    with TestClient(capp) as c:
        yield c


def _project(c, app, *, plan="free", email="dev@example.com", name="Acme Labs", project="todo-app") -> dict:
    s = account(c, email)
    o, t, h = org(c, s, name, plan)
    run(app, 5)
    r = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": project}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["operation"]["project_id"]
    app.state.cache_test_pids = getattr(app.state, "cache_test_pids", []) + [pid]
    run(app)
    api = c.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    return {"pid": pid, "oid": o["id"], "h": h, "s": s, "ws": t["workspace_id"], "api": api, "email": email}


def _op(c, app, p, r) -> dict:
    assert r.status_code == 202, r.text
    run(app, 5)
    op = c.get(f"/v1/operations/{r.json()['operation']['id']}", headers=p["h"]).json()
    assert op["state"] == "succeeded", op
    return op


def _enable(c, app, p) -> dict:
    _op(c, app, p, c.post(f"/v1/projects/{p['pid']}/services", json={"service": "cache"}, headers=p["h"]))
    v = _view(c, p)
    assert v["enabled"] and v["state"] == "ready" and v["access"] == "on", v
    return v


def _disable(c, app, p) -> None:
    _op(c, app, p, c.delete(f"/v1/projects/{p['pid']}/services/cache?confirm=true", headers=p["h"]))


def _view(c, p) -> dict:
    r = c.get(f"/strata/v1/projects/{p['pid']}/cache", headers=p["h"])
    assert r.status_code == 200, r.text
    return r.json()


def svc(p) -> dict:
    return {"Authorization": "Bearer " + p["api"]["service_role_key"]}


def cmd(c, p, *argv, headers=None):
    return c.post(f"/p/{p['pid']}/cache/v1", json=list(argv), headers=headers or svc(p))


def ok(c, p, *argv):
    r = cmd(c, p, *argv)
    assert r.status_code == 200, r.text
    return r.json()["result"]


def be(app):
    return S.backend(app.state.platform)


def _s(v):
    return v.decode() if isinstance(v, bytes) else str(v)


def user_of(app, pid) -> dict | None:
    """The project's ACL user as the server has it: {"flags": [...], ...} or None."""
    try:
        got = be(app).admin("ACL", "GETUSER", pid)
    except B.CommandError:
        return None
    if got is None:
        return None
    if isinstance(got, dict):
        return {_s(k): v for k, v in got.items()}
    return {_s(got[i]): got[i + 1] for i in range(0, len(got) - 1, 2)}


def proxy_entry(app, pid) -> dict:
    got = be(app).admin("HGETALL", S.PROXY_KEY.format(pid=pid))
    if isinstance(got, dict):
        return {_s(k): _s(v) for k, v in got.items()}
    return {_s(got[i]): _s(got[i + 1]) for i in range(0, len(got) - 1, 2)}


def flags(app, pid) -> set:
    u = user_of(app, pid)
    return {_s(f) for f in (u or {}).get("flags", [])}


def server_keys(app, pid) -> list[str]:
    b, out, cursor = be(app), [], b"0"
    while True:
        cursor, keys = b.admin("SCAN", cursor, "MATCH", f"p:{pid}:*", "COUNT", "1000")
        out += [_s(k) for k in keys]
        if _s(cursor) == "0":
            return sorted(out)


def as_project(app, pid, password, *cmds):
    return be(app).as_user(pid, password, [list(c) for c in cmds])


def internal(app, pid) -> str:
    with app.state.platform.sessions() as db:
        return S.internal_password(app.state.platform, db.get(StrataCache, pid))


def audits(app, action) -> list[AuditEvent]:
    with app.state.platform.sessions() as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.action == action)))


def cache_row(app, pid) -> StrataCache | None:
    with app.state.platform.sessions() as db:
        r = db.get(StrataCache, pid)
        if r is not None:
            db.expunge(r)
        return r


def small_plan(monkeypatch, **kw):
    monkeypatch.setitem(P.PLANS, "free", dataclasses.replace(P.PLANS["free"], **kw))


# ---- the rules: ACL users and the HTTP API's command table -----------------------------------------------

PID = "prj_0123456789abcdef0123"
OTHER = "prj_fedcba9876543210fedc"


def test_acl_rule_keys_channels_and_never_allowed_commands():
    rule = acl.project_rule(PID, ["a" * 64])
    assert rule[:2] == ["reset", "on"] and "#" + "a" * 64 in rule
    assert f"~p:{PID}:*" in rule and f"&p:{PID}:*" in rule and "resetchannels" in rule and "-@all" in rule
    assert not any(r in ("~*", "&*", "allkeys", "allchannels", "+@all", "nopass") for r in rule)
    allowed = {r[1:] for r in rule if r.startswith("+")}
    assert not allowed & acl.NEVER
    for c in ("scan", "keys", "randomkey", "dbsize", "info", "client|list", "client|tracking", "eval", "select",
              "flushall", "config", "migrate", "swapdb", "monitor", "debug", "acl", "reset"):
        assert c not in allowed, c
    assert {"get", "set", "del", "publish", "subscribe", "multi", "blpop", "auth"} <= allowed
    # No usable password: off, whatever was asked.
    assert acl.project_rule(PID, [], on=True)[1] == "off" and acl.project_rule(PID, ["nothex"])[1] == "off"
    # Over its quota: reads and what frees memory only.
    full = {r[1:] for r in acl.project_rule(PID, ["a" * 64], over_quota=True) if r.startswith("+")}
    assert {"get", "del", "unlink", "expire", "hgetall", "lpop"} <= full
    assert not {"set", "append", "lpush", "hset", "sadd", "zadd", "xadd", "setrange", "incr"} & full


def test_a_careless_edit_never_opens_an_enumerating_command(monkeypatch):
    monkeypatch.setattr(acl, "DIRECT_ALLOWED", acl.DIRECT_ALLOWED + ("scan",))
    with pytest.raises(ValueError, match="never-allowed"):
        acl.project_rule(PID, ["a" * 64])


def test_platform_users_rules():
    proxy = acl.proxy_rule("b" * 64)
    assert "%R~_cp:proxy:*" in proxy and "~_cp:ops:*" in proxy and "-@all" in proxy
    assert not any(r.startswith("~p:") or r in ("~*", "+@all") for r in proxy)
    exporter = acl.exporter_rule("c" * 64)
    assert not any(r.startswith("~") or r.startswith("%") for r in exporter) and "+info" in exporter
    with pytest.raises(ValueError):
        acl.prefix("../prj_x")
    assert acl.username(PID) == PID


def test_internal_password_is_per_project_and_generation():
    a = acl.internal_password("master", PID, 1)
    assert a == acl.internal_password("master", PID, 1)
    assert len({a, acl.internal_password("master", PID, 2), acl.internal_password("master", OTHER, 1),
                acl.internal_password("other", PID, 1)}) == 4


@pytest.mark.parametrize("argv,why", [
    (["KEYS", "*"], "SCAN"), (["BLPOP", "q", "0"], "blocks"), (["SUBSCRIBE", "c"], "connection"),
    (["MULTI"], "multi-exec"), (["EVAL", "return 1", "0"], ""), (["FLUSHALL"], ""), (["CONFIG", "GET", "*"], ""),
    (["SELECT", "1"], ""), (["CLIENT", "LIST"], ""), (["RANDOMKEY"], ""), (["MIGRATE", "h", "1", "k", "0", "1"], ""),
    (["NOSUCHCOMMAND"], ""), (["SORT", "k", "BY", "w_*"], "BY"), (["SORT", "k", "GET", "#"], "")])
def test_http_api_refuses(argv, why):
    with pytest.raises(C.Refused) as e:
        C.check(argv)
        C.key_positions(argv)
    assert why.lower() in str(e.value).lower()


def test_http_api_prefixes_every_key_and_channel():
    pre = f"p:{PID}:"
    cases = {
        ("GET", "k"): ["GET", pre + "k"],
        ("MSET", "a", "1", "b", "2"): ["MSET", pre + "a", "1", pre + "b", "2"],
        ("COPY", "a", "b"): ["COPY", pre + "a", pre + "b"],
        ("DEL", "a", "b", "c"): ["DEL", pre + "a", pre + "b", pre + "c"],
        ("ZUNIONSTORE", "d", "2", "a", "b", "WEIGHTS", "1", "2"): ["ZUNIONSTORE", pre + "d", "2", pre + "a", pre + "b",
                                                                  "WEIGHTS", "1", "2"],
        ("XREAD", "COUNT", "1", "STREAMS", "s1", "s2", "0", "0"): ["XREAD", "COUNT", "1", "STREAMS", pre + "s1",
                                                                   pre + "s2", "0", "0"],
        ("PUBLISH", "news", "hi"): ["PUBLISH", pre + "news", "hi"],
        ("SET", "k", "v", "EX", "5"): ["SET", pre + "k", "v", "EX", "5"],
        ("SORT", "k", "STORE", "d"): ["SORT", pre + "k", "STORE", pre + "d"],
    }
    for argv, want in cases.items():
        C.check(list(argv))
        assert C.prefixed(list(argv), PID) == want, argv
    assert C.check(["SCAN", "0"]) == "scan" and "scan" in C.PLATFORM
    assert C.growing("set") and not C.growing("get") and not C.growing("del")
    assert C.unprefixed("lmpop", [(pre + "q").encode(), [b"x"]], PID)[0] == b"q"


# ---- the server enforces each project's user (the same checks for the HTTP API and TLS) --------------------

def test_scan_keys_randomkey_ignore_key_patterns_on_the_server(capp):
    """The verified fact the design rests on: a user limited to `~p:A:*` but allowed SCAN, KEYS or
    RANDOMKEY still sees every other project's key names (Valkey checks patterns against key
    arguments only, and these take none). So none of them is on any project's allow-list."""
    b = be(capp)
    pw = "scan-probe-password-0001"
    b.admin("SET", f"p:{OTHER}:secret", "x")
    b.admin("ACL", "SETUSER", "cp-test-scan", "reset", "on", "#" + acl.sha256_hex(pw), f"~p:{PID}:*", "-@all",
            "+scan", "+keys", "+randomkey", "+get")
    try:
        scan, keys, random_key, get = b.as_user("cp-test-scan", pw, [
            ["SCAN", "0", "MATCH", f"p:{OTHER}:*", "COUNT", "10000"], ["KEYS", f"p:{OTHER}:*"], ["RANDOMKEY"],
            ["GET", f"p:{OTHER}:secret"]])
        assert f"p:{OTHER}:secret".encode() in scan[1]
        if b.real:  # the stand-in runs only what the platform uses
            assert f"p:{OTHER}:secret".encode() in keys and random_key is not None
        assert isinstance(get, B.CommandError) and "NOPERM" in str(get)
    finally:
        b.admin("ACL", "DELUSER", "cp-test-scan")
        b.admin("DEL", f"p:{OTHER}:secret")


def test_a_project_user_on_the_server_reaches_only_its_prefix(cc, capp):
    a = _project(cc, capp)
    _enable(cc, capp, a)
    pid = a["pid"]
    pw = internal(capp, pid)
    b = be(capp)
    b.admin("SET", f"p:{OTHER}:secret", "theirs")
    try:
        mine = f"p:{pid}:k"
        out = as_project(capp, pid, pw, ["SET", mine, "v"], ["GET", mine], ["GET", f"p:{OTHER}:secret"],
                         ["MGET", mine, f"p:{OTHER}:secret"], ["COPY", f"p:{OTHER}:secret", mine + "2"],
                         ["SCAN", "0"], ["KEYS", "*"], ["RANDOMKEY"], ["DBSIZE"], ["INFO"], ["CLIENT", "LIST"],
                         ["EVAL", "return 1", "0"], ["SELECT", "0"], ["FLUSHALL"], ["CONFIG", "GET", "*"],
                         ["PUBLISH", f"p:{OTHER}:news", "x"], ["ACL", "LIST"])
        assert out[0] == b"OK" and out[1] == b"v"
        for r in out[2:]:
            assert isinstance(r, B.CommandError) and "NOPERM" in str(r), r
        if b.real:
            for c in (["CLIENT", "TRACKING", "ON", "BCAST"], ["SORT", mine, "BY", f"p:{OTHER}:*"],
                      ["OBJECT", "ENCODING", f"p:{OTHER}:secret"], ["MIGRATE", "127.0.0.1", "1", "", "0", "1",
                                                                     "KEYS", f"p:{OTHER}:secret"]):
                r = as_project(capp, pid, pw, c)[0]
                assert isinstance(r, B.CommandError), (c, r)
        assert _s(b.admin("GET", f"p:{OTHER}:secret")) == "theirs"
        # A wrong password never signs in.
        with pytest.raises(B.AuthFailed):
            as_project(capp, pid, "not-the-password", ["PING"])
    finally:
        b.admin("DEL", f"p:{OTHER}:secret")


# ---- enabling, plans ---------------------------------------------------------------------------------------

def test_enable_from_the_api_with_the_plans_limits(cc, capp):
    p = _project(cc, capp)
    cat = cc.get(f"/v1/projects/{p['pid']}/services", headers=p["h"]).json()["catalog"]
    card = next(x for x in cat if x["service"] == "cache")
    assert card["display_name"] == "Cache" and card["entitled"]
    v = _view(cc, p)
    assert v["offered"] and not v["enabled"] and v["usage"] is None
    v = _enable(cc, capp, p)
    free = P.PLANS["free"]
    assert v["limits"] == {"plan": "free", "memory_bytes": free.cache_memory_bytes, "ops_per_s": free.cache_ops_per_s,
                           "connections": free.cache_connections, "request_bytes": free.cache_request_bytes}
    assert (free.cache_memory_bytes, free.cache_ops_per_s, free.cache_connections) == (30 * 1024 ** 2, 1000, 30)
    pro, com = P.PLANS["payg"], P.PLANS["committed"]
    assert pro.cache_memory_bytes == 256 * 1024 ** 2 and com.cache_memory_bytes == 1024 ** 3
    assert free.cache_memory_bytes < pro.cache_memory_bytes < com.cache_memory_bytes
    assert v["http"]["url"].endswith(f"/p/{p['pid']}/cache/v1") and v["direct"]["host"] == HOST
    assert v["direct"]["username"] == p["pid"] and v["direct"]["port"] == 6380 and not v["direct"]["enabled"]
    # The ACL user exists, on, with the project's rule.
    assert "on" in flags(capp, p["pid"])
    # Enabling twice is refused like any engine.
    assert cc.post(f"/v1/projects/{p['pid']}/services", json={"service": "cache"}, headers=p["h"]).status_code == 409


def test_not_offered_means_not_listed_and_not_enabled(settings, cache_server):
    app = create_app(dataclasses.replace(settings, strata_show_links=True, strata_cache=False))
    try:
        with TestClient(app) as c:
            p = _project(c, app)
            cat = c.get(f"/v1/projects/{p['pid']}/services", headers=p["h"]).json()["catalog"]
            assert "cache" not in {x["service"] for x in cat}
            r = c.post(f"/v1/projects/{p['pid']}/services", json={"service": "cache"}, headers=p["h"])
            assert r.status_code in (409, 422, 503) and "cache" in r.text.lower(), r.text
            assert c.get(f"/strata/v1/projects/{p['pid']}/cache", headers=p["h"]).json()["offered"] is False
            assert c.post(f"/strata/v1/projects/{p['pid']}/cache/direct:enable", headers=p["h"]).status_code >= 400
    finally:
        _cleanup(app)


def test_pro_gets_pro_limits(cc, capp):
    p = _project(cc, capp, plan="pro")
    v = _enable(cc, capp, p)
    want = P.PLANS["payg"] if v["limits"]["plan"] == "payg" else P.PLANS[v["limits"]["plan"]]
    assert v["limits"]["memory_bytes"] == want.cache_memory_bytes
    assert v["limits"]["plan"] in ("payg", "free")  # a Pro org not yet opted in to paid use is held to Free


# ---- the HTTP API ----------------------------------------------------------------------------------------

def test_http_api_single_pipeline_transaction_and_base64(cc, capp):
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    assert ok(cc, p, "SET", "greeting", "hello", "EX", "60") == "OK"
    assert ok(cc, p, "GET", "greeting") == "hello" and ok(cc, p, "INCR", "n") == 1 and ok(cc, p, "INCRBY", "n", 2) == 3
    assert 0 < ok(cc, p, "TTL", "greeting") <= 60
    # On the server, under the project's prefix only.
    assert server_keys(capp, pid) == [f"p:{pid}:greeting", f"p:{pid}:n"]
    # A pipeline: results in order, an error in its place.
    r = cc.post(f"/p/{pid}/cache/v1/pipeline", json=[["SET", "a", "1"], ["KEYS", "*"], ["GET", "a"],
                                                     ["LPUSH", "a", "x"]], headers=svc(p))
    assert r.status_code == 200, r.text
    got = r.json()
    assert got[0] == {"result": "OK"} and got[2] == {"result": "1"}
    assert "SCAN" in got[1]["error"] and "WRONGTYPE" in got[3]["error"]
    # SCAN: only the project's keys, without the prefix.
    nxt, names = ok(cc, p, "SCAN", "0", "MATCH", "*", "COUNT", "1000")
    assert nxt == "0" and sorted(names) == ["a", "greeting", "n"]
    assert ok(cc, p, "SCAN", "0", "MATCH", "g*", "COUNT", "1000")[1] == ["greeting"]
    # A transaction: all or nothing.
    r = cc.post(f"/p/{pid}/cache/v1/multi-exec", json=[["SET", "t1", "1"], ["INCR", "t1"]], headers=svc(p))
    assert r.status_code == 200 and r.json() == [{"result": "OK"}, {"result": 2}], r.text
    r = cc.post(f"/p/{pid}/cache/v1/multi-exec", json=[["SET", "t2", "1"], ["SCAN", "0"]], headers=svc(p))
    assert r.status_code >= 400 and ok(cc, p, "EXISTS", "t2") == 0
    # Base64 (Upstash-Encoding): every string but OK.
    r = cc.post(f"/p/{pid}/cache/v1/pipeline", json=[["SET", "b", "été"], ["GET", "b"]],
                headers={**svc(p), "Upstash-Encoding": "base64"})
    assert r.json() == [{"result": "OK"}, {"result": "w6l0w6k="}]
    # Malformed: a clear 4xx, nothing run.
    for body in ({"cmd": "GET"}, [], [["GET"], {"x": 1}], ["SET", "k", {"v": 1}], ["SET", None, "v"]):
        r = cc.post(f"/p/{pid}/cache/v1", json=body, headers=svc(p))
        assert 400 <= r.status_code < 500 and "error" in r.json(), (body, r.text)
    # A command's own error: 400 with Upstash's {"error": ...}, nothing about the prefix.
    r = cmd(cc, p, "INCR", "greeting")
    assert r.status_code == 400 and "not an integer" in r.json()["error"] and pid not in r.text
    # KEYS refused with the way out.
    r = cmd(cc, p, "KEYS", "*")
    assert r.status_code == 422 and "SCAN" in r.json()["error"]


def test_only_the_service_role_key_opens_the_http_api(cc, capp):
    from control_plane.strata import tokens
    from control_plane.strata.dataplane import project_secret

    p = _project(cc, capp)
    q = _project(cc, capp, email="other@example.com", name="Other Org", project="other-app")
    _enable(cc, capp, p)
    _enable(cc, capp, q)
    pid = p["pid"]
    ok(cc, p, "SET", "k", "v")
    with capp.state.platform.sessions() as db:
        row, secret = project_secret(db, capp.state.platform, db.get(Project, pid), create=False)
        user_jwt = tokens.sign({"ref": pid, "gen": row.generation, "role": "authenticated", "sub": "u-1",
                                "exp": int(time.time()) + 600}, secret)
        forged = tokens.sign({"ref": pid, "gen": row.generation, "role": "service_role"}, "not-the-secret")
    url = f"/p/{pid}/cache/v1"
    for h, status in (({"apikey": p["api"]["anon_key"]}, 403), ({"Authorization": "Bearer " + p["api"]["anon_key"]}, 403),
                      ({"Authorization": "Bearer " + user_jwt}, 403), ({}, 401), ({"apikey": "garbage"}, 401),
                      ({"Authorization": "Bearer " + forged}, 401), (svc(q), 401),
                      # Another project's credential beside this project's public anon key (or even
                      # its service key) is invalid here, never judged by role: every key presented
                      # must be this project's (the access matrix's b_user).
                      ({"apikey": p["api"]["anon_key"], "Authorization": "Bearer " + q["api"]["anon_key"]}, 401),
                      ({"apikey": p["api"]["anon_key"], **svc(q)}, 401),
                      ({"apikey": p["api"]["service_role_key"], **svc(q)}, 401),
                      ({"apikey": q["api"]["service_role_key"], **svc(p)}, 401)):
        r = cc.post(url, json=["GET", "k"], headers=h)
        assert r.status_code == status, (h, r.text)
        assert "\"v\"" not in r.text
    r = cc.post(url, json=["GET", "k"], headers={"apikey": p["api"]["anon_key"]})
    assert r.json()["code"] == "forbidden" or "service_role" in r.json()["error"]
    # The apikey header works like the Bearer one.
    assert cc.post(url, json=["GET", "k"], headers={"apikey": p["api"]["service_role_key"]}).json() == {"result": "v"}
    # A rotated key stops at once.
    old = p["api"]["service_role_key"]
    assert cc.post(f"/strata/v1/projects/{pid}/api:rotate", headers=p["h"]).status_code == 200
    assert cc.post(url, json=["GET", "k"], headers={"apikey": old}).status_code == 401
    # Unknown or deleted project: 404, never a hint.
    assert cc.post("/p/prj_00000000000000000000/cache/v1", json=["GET", "k"], headers=svc(p)).status_code == 404


def test_two_projects_never_see_each_others_keys(cc, capp):
    a = _project(cc, capp)
    b = _project(cc, capp, email="other@example.com", name="Other Org", project="other-app")
    _enable(cc, capp, a)
    _enable(cc, capp, b)
    A, Bp = a["pid"], b["pid"]
    ok(cc, a, "SET", "shared-name", "a-secret")
    ok(cc, b, "SET", "shared-name", "b-value")
    assert ok(cc, a, "GET", "shared-name") == "a-secret" and ok(cc, b, "GET", "shared-name") == "b-value"
    for probe in (["GET", f"p:{A}:shared-name"], ["MGET", f"p:{A}:shared-name", f"../{A}:shared-name"],
                  ["EXISTS", f"p:{A}:shared-name"], ["COPY", f"p:{A}:shared-name", "x"],
                  ["SCAN", "0", "MATCH", f"*{A}*", "COUNT", "1000"], ["SCAN", "0", "MATCH", "*", "COUNT", "1000"]):
        r = cmd(cc, b, *probe)
        assert "a-secret" not in r.text and A not in r.text, (probe, r.text)
    assert ok(cc, b, "DEL", "shared-name") == 1 and ok(cc, a, "GET", "shared-name") == "a-secret"
    assert all(k.startswith(f"p:{A}:") for k in server_keys(capp, A))
    # Channels too: B's PUBLISH lands on B's channel.
    ok(cc, b, "PUBLISH", "news", "hi")
    if not be(capp).real:
        assert be(capp).published[-1][0] == f"p:{Bp}:news".encode()


# ---- quotas and limits -----------------------------------------------------------------------------------

def test_memory_quota_refuses_writes_reads_and_deletes_still_work(cc, capp, monkeypatch):
    small_plan(monkeypatch, cache_memory_bytes=150_000)
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    big = "x" * 60_000
    assert ok(cc, p, "SET", "a", big) == "OK" and ok(cc, p, "SET", "b", big) == "OK"
    # Counted as written since the last measurement: the third is refused before it runs.
    r = cmd(cc, p, "SET", "c", big)
    assert r.status_code == 507 and r.json()["code"] == "cache_full" and "reads and deletes" in r.json()["next_step"]
    assert "146 KB" in r.json()["error"]
    assert ok(cc, p, "EXISTS", "c") == 0
    # Direct connections write without the API's check in front: one pushes it over.
    assert as_project(capp, pid, internal(capp, pid), ["SET", f"p:{pid}:d", "y" * 60_000]) == [b"OK"]
    # The meter measures, marks it full and turns the ACL user read-and-delete.
    S.meter_pass(capp.state.platform)
    row = cache_row(capp, pid)
    assert row.over_quota and row.acl_state == "over_quota" and row.used_bytes > 150_000 and row.keys == 3
    v = _view(cc, p)
    assert v["usage"]["over_quota"] and v["usage"]["percent"] > 100 and v["access"] == "over_quota"
    assert cmd(cc, p, "SET", "e", "1").status_code == 507
    # On the server itself: writes NOPERM, reads and deletes fine (the TLS path has no API in front).
    pw = internal(capp, pid)
    w, rd, dl = as_project(capp, pid, pw, ["SET", f"p:{pid}:e", "1"], ["GET", f"p:{pid}:a"], ["DEL", f"p:{pid}:d"])
    assert isinstance(w, B.CommandError) and "NOPERM" in str(w) and rd == big.encode() and dl == 1
    assert ok(cc, p, "GET", "a") == big and ok(cc, p, "DEL", "a", "b") == 2
    S.meter_pass(capp.state.platform)
    assert not cache_row(capp, pid).over_quota and cache_row(capp, pid).acl_state == "on"
    assert ok(cc, p, "SET", "e", "1") == "OK"


def test_request_size_and_command_rate_limits(cc, capp, monkeypatch):
    small_plan(monkeypatch, cache_request_bytes=10_000, cache_ops_per_s=20)
    p = _project(cc, capp)
    _enable(cc, capp, p)
    r = cmd(cc, p, "SET", "k", "x" * 20_000)
    assert r.status_code == 413 and ok(cc, p, "EXISTS", "k") == 0
    r = cc.post(f"/p/{p['pid']}/cache/v1/pipeline", json=[["INCR", "n"]] * 25, headers=svc(p))
    assert r.status_code == 429 and r.headers.get("Retry-After") == "1", r.text
    assert "a second" in r.json()["error"]
    r = cc.post(f"/p/{p['pid']}/cache/v1/pipeline", json=[["PING"]] * 1001, headers=svc(p))
    assert r.status_code == 413


# ---- lifecycle -------------------------------------------------------------------------------------------

def test_disable_deletes_every_key_and_the_user_and_enable_starts_empty(cc, capp):
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    for i in range(30):
        ok(cc, p, "SET", f"k{i}", str(i))
    assert len(server_keys(capp, pid)) == 30
    # Without confirmation: the impact, nothing done.
    r = cc.delete(f"/v1/projects/{pid}/services/cache", headers=p["h"])
    assert r.status_code == 409 and r.json().get("confirm_required"), r.text
    _disable(cc, capp, p)
    assert server_keys(capp, pid) == [] and user_of(capp, pid) is None and cache_row(capp, pid) is None
    assert be(capp).admin("EXISTS", S.PROXY_KEY.format(pid=pid)) == 0
    assert cmd(cc, p, "GET", "k1").status_code == 409
    v = _enable(cc, capp, p)
    assert ok(cc, p, "GET", "k1") is None and v["usage"]["keys"] == 0


def _pause(cc, capp, p):
    from control_plane.strata import inactivity as I
    from tests.test_strata_inactivity_pause import row

    def settle():
        clock.advance(3600)
        run(capp, 3)

    settle()
    clock.advance(7 * 86400)
    I.scan(capp.state.platform)
    settle()
    clock.advance(3 * 86400)
    I.scan(capp.state.platform)
    run(capp, 10)
    I.scan(capp.state.platform)
    assert row(capp, p["pid"]).state == "paused"
    r = cc.post("/strata/v1/signin", json={"email": p["email"], "password": "correct horse"})
    p["s"] = {"Authorization": f"Bearer {r.json()['session']}"}
    t = cc.post(f"/strata/v1/orgs/{p['oid']}/token", headers=p["s"]).json()
    p["h"] = {"Authorization": f"Bearer {t['token']}"}


def test_pause_blocks_every_way_in_and_restore_brings_it_back(cc, capp):
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    ok(cc, p, "SET", "kept", "yes")
    pw = internal(capp, pid)
    _pause(cc, capp, p)
    assert "off" in flags(capp, pid) and cache_row(capp, pid).acl_state == "off"
    with pytest.raises(B.AuthFailed):
        as_project(capp, pid, pw, ["GET", f"p:{pid}:kept"])
    r = cmd(cc, p, "GET", "kept")
    assert r.status_code == 409 and "kept" not in r.text.replace("\"kept\"", "")
    assert server_keys(capp, pid) == [f"p:{pid}:kept"]  # the keys stay
    # The controller's pass keeps it off (a lost user isn't re-made on).
    S.meter_pass(capp.state.platform)
    assert "off" in flags(capp, pid)
    r = cc.post(f"/strata/v1/projects/{pid}:restore", headers=p["h"])
    assert r.status_code == 202, r.text
    run(capp, 10)
    assert "on" in flags(capp, pid) and cache_row(capp, pid).acl_state == "on"
    assert ok(cc, p, "GET", "kept") == "yes"


def _transfer(cc, capp, src, dst):
    from control_plane.models import Tenant

    with capp.state.platform.sessions() as db:
        slug = db.get(Tenant, dst["oid"]).slug
    offer = cc.post(f"/v1/projects/{src['pid']}/transfers", json={"to_tenant": slug}, headers=src["h"])
    assert offer.status_code == 201, offer.text
    r = cc.post(f"/v1/transfers/{offer.json()['id']}:accept", json={"workspace_id": dst["ws"]},
                headers={**dst["h"], "Idempotency-Key": os.urandom(8).hex()})
    assert r.status_code == 202, r.text
    run(capp, 10)
    op = cc.get(f"/v1/operations/{r.json()['operation']['id']}", headers=dst["h"]).json()
    assert op["state"] == "succeeded", op
    from control_plane.models import ProjectTransfer

    with capp.state.platform.sessions() as db:
        op["transfer"] = dict(db.get(ProjectTransfer, offer.json()["id"]).result or {})
    return op


def test_transfer_moves_the_keys_and_ends_every_old_way_in(cc, capp):
    from control_plane.transfers import MOVE, TRANSFER_RULES

    assert TRANSFER_RULES["StrataCache"][0] == MOVE
    src = _project(cc, capp)
    dst = _project(cc, capp, email="buyer@example.com", name="Buyer Inc", project="buyer-app")
    _enable(cc, capp, src)
    pid = src["pid"]
    ok(cc, src, "SET", "kept", "yes")
    assert cc.post(f"/strata/v1/projects/{pid}/cache/direct:enable", headers=src["h"]).status_code == 200
    assert cc.put(f"/strata/v1/projects/{pid}/cache/direct/allow-list", json={"cidrs": [{"cidr": "52.94.76.0/24"}]},
                  headers=src["h"]).status_code == 200
    customer = cc.post(f"/strata/v1/projects/{pid}/cache/direct/password:reveal", headers=src["h"]).json()["password"]
    old_internal, gen = internal(capp, pid), cache_row(capp, pid).generation
    as_project(capp, pid, customer, ["PING"])
    op = _transfer(cc, capp, src, dst)
    assert op["transfer"].get("cache_reset") is True
    row = cache_row(capp, pid)
    assert row.generation == gen + 1 and row.tenant_id == dst["oid"] and not row.direct_enabled
    assert row.cidrs == [] and row.password_hash is None
    for pw in (old_internal, customer):
        with pytest.raises(B.AuthFailed):
            as_project(capp, pid, pw, ["PING"])
    assert pid in be(capp).killed if not be(capp).real else True
    assert be(capp).admin("EXISTS", S.PROXY_KEY.format(pid=pid)) == 0
    # The keys moved with the project; the new owner reads them with its own key.
    dst["api"] = cc.get(f"/strata/v1/projects/{pid}/api", headers=dst["h"]).json()
    dst["pid"] = pid
    assert ok(cc, dst, "GET", "kept") == "yes"
    assert cc.get(f"/strata/v1/projects/{pid}/cache", headers=src["h"]).status_code in (403, 404)


def test_deleting_the_project_deletes_its_keys_and_user(cc, capp):
    p = _project(cc, capp)
    q = _project(cc, capp, email="other@example.com", name="Other Org", project="other-app")
    _enable(cc, capp, p)
    _enable(cc, capp, q)
    ok(cc, p, "SET", "k", "v")
    ok(cc, q, "SET", "k", "theirs")
    r = cc.delete(f"/v1/projects/{p['pid']}", headers=p["h"])
    assert r.status_code == 202, r.text
    run(capp, 10)
    assert server_keys(capp, p["pid"]) == [] and user_of(capp, p["pid"]) is None and cache_row(capp, p["pid"]) is None
    assert ok(cc, q, "GET", "k") == "theirs" and user_of(capp, q["pid"]) is not None


def test_offboarding_deletes_every_projects_keys_and_users(cc, capp):
    p = _project(cc, capp)
    _enable(cc, capp, p)
    ok(cc, p, "SET", "k", "v")
    r = cc.post(f"/v1/tenants/{p['oid']}:offboard", headers=p["h"])
    assert r.status_code == 202, r.text
    run(capp, 15)
    assert server_keys(capp, p["pid"]) == [] and user_of(capp, p["pid"]) is None


# ---- direct access: reveal, rotate, allow-list -------------------------------------------------------------

def test_direct_access_reveal_rotate_allow_list_audited(cc, capp):
    from tests.test_strata_team import join

    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid, base = p["pid"], f"/strata/v1/projects/{p['pid']}/cache"
    # Off by default: no customer password, nothing for the proxy.
    assert be(capp).admin("EXISTS", S.PROXY_KEY.format(pid=pid)) == 0
    assert cc.post(base + "/direct/password:reveal", headers=p["h"]).status_code == 409
    v = cc.post(base + "/direct:enable", headers=p["h"]).json()
    assert v["direct"]["enabled"] and v["direct"]["password_pending_reveal"] and v["direct"]["cidrs"] == []
    assert v["direct"]["uri"] == f"rediss://{pid}:<password>@{HOST}:6380"
    proxy = proxy_entry(capp, pid)
    assert proxy["on"] == "1" and json.loads(proxy["cidrs"]) == [] and proxy["project"] == pid
    assert proxy["connections"] == str(P.PLANS["free"].cache_connections)
    # Who may: owners only (a developer can read the page, not the password).
    dev = join(cc, p["s"], p["oid"], "dev2@example.com", "developer")
    dh = {"Authorization": "Bearer " + cc.post(f"/strata/v1/orgs/{p['oid']}/token", headers=dev).json()["token"]}
    assert cc.get(base, headers=dh).status_code == 200
    for path in ("/direct/password:reveal", "/direct:rotate", "/direct:disable"):
        assert cc.post(base + path, headers=dh).status_code == 403, path
    assert cc.put(base + "/direct/allow-list", json={"cidrs": []}, headers=dh).status_code == 403
    # Reveal: once, no-store, audited; the password signs in as the project.
    r = cc.post(base + "/direct/password:reveal", headers=p["h"])
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    pw = r.json()["password"]
    assert r.json()["username"] == pid and r.json()["uri"] == f"rediss://{pid}:{pw}@{HOST}:6380" and len(pw) >= 32
    assert as_project(capp, pid, pw, ["PING"]) == [b"PONG"]
    again = cc.post(base + "/direct/password:reveal", headers=p["h"])
    assert again.status_code == 409 and pw not in again.text
    ev = audits(capp, "cache.direct.password.reveal")
    assert [e.result for e in ev] == ["error", "ok", "error"] and not any(pw in json.dumps(e.details or {}) for e in ev)
    assert not cache_row(capp, pid).reveal_ref and cache_row(capp, pid).password_hash == acl.sha256_hex(pw)
    # Rotate: the old password stops, a new one can be shown once.
    v = cc.post(base + "/direct:rotate", headers=p["h"]).json()
    assert v["direct"]["password_pending_reveal"]
    with pytest.raises(B.AuthFailed):
        as_project(capp, pid, pw, ["PING"])
    pw2 = cc.post(base + "/direct/password:reveal", headers=p["h"]).json()["password"]
    assert pw2 != pw and as_project(capp, pid, pw2, ["PING"]) == [b"PONG"]
    assert len(audits(capp, "cache.direct.rotate")) == 1
    # The HTTP API keeps working through it all (its own internal password).
    assert ok(cc, p, "PING") == "PONG"
    # The allow-list: public addresses only, normalized, audited, read by the proxy.
    for bad in ("0.0.0.0/0", "10.0.0.0/8", "192.168.1.5", "not-an-ip", "127.0.0.1", "203.0.113.0/24"):
        r = cc.put(base + "/direct/allow-list", json={"cidrs": [{"cidr": bad}]}, headers=p["h"])
        assert r.status_code == 422, (bad, r.text)
    r = cc.put(base + "/direct/allow-list", json={"cidrs": [{"cidr": "34.120.0.7", "label": "office"},
                                                            {"cidr": "52.94.76.0/24"}]}, headers=p["h"])
    assert r.status_code == 200, r.text
    assert [c["cidr"] for c in r.json()["direct"]["cidrs"]] == ["34.120.0.7/32", "52.94.76.0/24"]
    proxy = proxy_entry(capp, pid)
    assert json.loads(proxy["cidrs"]) == ["34.120.0.7/32", "52.94.76.0/24"]
    assert audits(capp, "cache.direct.allow_list")[-1].details["cidrs"] == ["34.120.0.7/32", "52.94.76.0/24"]
    # Off: the password goes, the proxy entry goes, the HTTP API stays.
    v = cc.post(base + "/direct:disable", headers=p["h"]).json()
    assert not v["direct"]["enabled"] and be(capp).admin("EXISTS", S.PROXY_KEY.format(pid=pid)) == 0
    with pytest.raises(B.AuthFailed):
        as_project(capp, pid, pw2, ["PING"])
    assert ok(cc, p, "PING") == "PONG"
    assert {e.action for e in audits(capp, "cache.direct.enable") + audits(capp, "cache.direct.disable")} == {
        "cache.direct.enable", "cache.direct.disable"}


def test_direct_access_needs_the_proxy_address(settings, cache_server):
    url, pw = cache_server or ("", "")
    app = create_app(dataclasses.replace(settings, strata_show_links=True, strata_cache=True, strata_cache_host="",
                                         strata_cache_url=url, strata_cache_password=pw))
    try:
        with TestClient(app) as c:
            p = _project(c, app)
            v = _enable(c, app, p)
            assert v["offered"] and not v["direct_offered"] and v["direct"]["uri"] is None
            r = c.post(f"/strata/v1/projects/{p['pid']}/cache/direct:enable", headers=p["h"])
            assert r.status_code == 503 and "HTTP API" in r.json()["error"]["next_step"]
            assert ok(c, p, "PING") == "PONG"
    finally:
        _cleanup(app)


# ---- the TLS proxy, end to end ----------------------------------------------------------------------------

def _cert(tmp: Path) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import ipaddress

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    c, k = tmp / "tls.crt", tmp / "tls.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return str(c), str(k)


def _resp(v) -> bytes:
    if isinstance(v, B.CommandError):
        return b"-" + str(v).encode() + b"\r\n"
    if v is None:
        return b"$-1\r\n"
    if isinstance(v, bool):
        v = int(v)
    if isinstance(v, int):
        return b":%d\r\n" % v
    if isinstance(v, (list, tuple)):
        return b"*%d\r\n" % len(v) + b"".join(_resp(x) for x in v)
    b = v if isinstance(v, bytes) else str(v).encode()
    return b"$%d\r\n%s\r\n" % (len(b), b)


class FakeServer:
    """The stand-in behind a tiny RESP server, for the proxy when there's no real Valkey: AUTH
    signs a connection in as a user; every command then runs as that user."""

    def __init__(self, fake):
        self.fake = fake

    async def handle(self, r, w):
        user = pw = None
        buf = b""
        try:
            while True:
                chunk = await r.read(65536)
                if not chunk:
                    return
                buf += chunk
                while True:
                    got = _parse(buf)
                    if got is None:
                        break
                    argv, used = got
                    buf = buf[used:]
                    if argv[0].lower() == b"auth":
                        try:
                            self.fake.as_user(argv[1].decode(), argv[2].decode(), [["PING"]])
                            user, pw = argv[1].decode(), argv[2].decode()
                            w.write(b"+OK\r\n")
                        except B.AuthFailed:
                            w.write(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
                    elif user is None:
                        w.write(b"-NOAUTH Authentication required.\r\n")
                    else:
                        try:
                            w.write(_resp(self.fake.as_user(user, pw, [[a for a in argv]])[0]))
                        except B.AuthFailed:
                            return  # the user was turned off or its password changed: closed
                await w.drain()
        finally:
            w.close()


def _parse(buf: bytes):
    if not buf.startswith(b"*"):
        return None
    end = buf.find(b"\r\n")
    if end < 0:
        return None
    n, pos, out = int(buf[1:end]), end + 2, []
    for _ in range(n):
        end = buf.find(b"\r\n", pos)
        if end < 0:
            return None
        ln = int(buf[pos + 1:end])
        if len(buf) < end + 2 + ln + 2:
            return None
        out.append(buf[end + 2:end + 2 + ln])
        pos = end + 2 + ln + 2
    return out, pos


@pytest.fixture
def tls_proxy(capp, tmp_path, monkeypatch):
    """The proxy (control_plane/strata/cache/proxy.py) on a loopback port with a throwaway
    certificate, in front of the real Valkey or the stand-in. 127.0.0.1 may be allow-listed here
    (the real allow-list refuses private addresses)."""
    from control_plane.strata.pipelines import endpoint

    real_check = endpoint.check_cidr
    monkeypatch.setattr(endpoint, "check_cidr", lambda raw: "127.0.0.1/32" if raw.strip().startswith("127.0.0.1")
                        else real_check(raw))
    b = be(capp)
    proxy_pw = "proxy-test-password-000001"
    b.admin("ACL", "SETUSER", acl.PROXY_USER, *acl.proxy_rule(acl.sha256_hex(proxy_pw)))
    cert, key = _cert(tmp_path)
    loop = asyncio.new_event_loop()
    started = threading.Event()
    box = {}

    async def main():
        if b.real:
            up_url = capp.state.platform.settings.strata_cache_url
        else:
            fs = await asyncio.start_server(FakeServer(b).handle, "127.0.0.1", 0)
            up_url = "redis://127.0.0.1:%d" % fs.sockets[0].getsockname()[1]
        px = X.Proxy(X.Upstream(up_url, proxy_pw))
        srv = await asyncio.start_server(px.handle, "127.0.0.1", 0, ssl=X.tls_context(cert, key))
        box.update(port=srv.sockets[0].getsockname()[1], proxy=px)
        asyncio.ensure_future(px.meter.flush_forever())
        box["stop"] = asyncio.Event()
        started.set()
        await box["stop"].wait()
        srv.close()
        rest = [x for x in asyncio.all_tasks() if x is not asyncio.current_task()]
        for x in rest:
            x.cancel()
        await asyncio.gather(*rest, return_exceptions=True)

    t = threading.Thread(target=lambda: loop.run_until_complete(main()), daemon=True)
    t.start()
    assert started.wait(10)
    yield {"port": box["port"], "ca": cert, "proxy": box["proxy"]}
    loop.call_soon_threadsafe(box["stop"].set)
    t.join(10)
    loop.close()
    if b.real:
        b.admin("ACL", "DELUSER", acl.PROXY_USER)


def _client(tp, user, password):
    import valkey

    return valkey.Valkey(host="127.0.0.1", port=tp["port"], username=user, password=password, ssl=True,
                         ssl_ca_certs=tp["ca"], socket_timeout=5, lib_name=None, lib_version=None)


def test_tls_proxy_end_to_end(cc, capp, tls_proxy, monkeypatch):
    import valkey

    small_plan(monkeypatch, cache_connections=2)
    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid, base = p["pid"], f"/strata/v1/projects/{p['pid']}/cache"
    cc.post(base + "/direct:enable", headers=p["h"])
    pw = cc.post(base + "/direct/password:reveal", headers=p["h"]).json()["password"]
    # Not on the allow-list (empty): refused like a wrong password, before the cache sees it.
    with pytest.raises((valkey.exceptions.AuthenticationError, valkey.exceptions.ResponseError,
                        valkey.exceptions.ConnectionError)):
        _client(tls_proxy, pid, pw).ping()
    assert cc.put(base + "/direct/allow-list", json={"cidrs": [{"cidr": "127.0.0.1"}]},
                  headers=p["h"]).status_code == 200
    r = _client(tls_proxy, pid, pw)
    pre = f"p:{pid}:"
    assert r.set(pre + "k", "v") and r.get(pre + "k") == b"v"
    ok(cc, p, "SET", "from-http", "1")
    assert r.get(pre + "from-http") == b"1" and ok(cc, p, "GET", "k") == "v"  # one key space, two ways in
    for c in (("GET", "other"), ("GET", f"p:{OTHER}:k"), ("SCAN", "0"), ("KEYS", "*"), ("INFO",), ("CLIENT", "LIST"),
              ("FLUSHALL",), ("EVAL", "return 1", "0")):
        with pytest.raises(valkey.exceptions.ResponseError, match="(?i)noperm|no permissions"):
            r.execute_command(*c)
    # A second sign-in on the same connection closes it.
    with pytest.raises((valkey.exceptions.ConnectionError, valkey.exceptions.ResponseError, ConnectionError)):
        r.execute_command("AUTH", acl.ADMIN_USER, CACHE_PW)
        r.execute_command("PING")
    # A wrong password, an unknown user, the platform's users: refused at the proxy.
    for u, x in ((pid, "wrong"), ("prj_00000000000000000000", pw), (acl.ADMIN_USER, CACHE_PW), ("default", "")):
        with pytest.raises((valkey.exceptions.AuthenticationError, valkey.exceptions.ResponseError,
                            valkey.exceptions.ConnectionError)):
            _client(tls_proxy, u, x).ping()
    # The plan's connections (2): a third is refused while two are open.
    a, b2 = _client(tls_proxy, pid, pw), _client(tls_proxy, pid, pw)
    assert a.ping() and b2.ping()
    with pytest.raises((valkey.exceptions.ConnectionError, valkey.exceptions.ResponseError)):
        _client(tls_proxy, pid, pw).ping()
    a.close()
    b2.close()
    # Plaintext to the TLS port: nothing.
    with socket.create_connection(("127.0.0.1", tls_proxy["port"]), timeout=5) as s:
        s.sendall(b"*1\r\n$4\r\nPING\r\n")
        try:
            assert b"PONG" not in s.recv(100)
        except (ConnectionResetError, socket.timeout):
            pass
    # Turned off: refused.
    cc.post(base + "/direct:disable", headers=p["h"])
    with pytest.raises((valkey.exceptions.AuthenticationError, valkey.exceptions.ResponseError,
                        valkey.exceptions.ConnectionError)):
        _client(tls_proxy, pid, pw).ping()


def test_proxy_parsing_and_allow_list():
    assert X.parse_first(b"*3\r\n$4\r\nAUTH\r\n$1\r\nu\r\n$1\r\np\r\n*1\r\n") == ([b"AUTH", b"u", b"p"], 28)
    assert X.parse_first(b"*3\r\n$4\r\nAUTH\r\n$1\r\nu\r\n") is None
    with pytest.raises(X.ProtocolError, match="inline"):  # RESP arrays only (TM-CACHE-4)
        X.parse_first(b"AUTH u p\r\nPING")
    with pytest.raises(X.ProtocolError):
        X.parse_first(b"*99\r\n")
    assert X.credentials([b"AUTH", b"u", b"p"]) == ("u", "p")
    assert X.credentials([b"AUTH", b"onlypassword"]) is None
    assert X.credentials([b"HELLO", b"3", b"AUTH", b"u", b"p"]) == ("u", "p")
    assert X.credentials([b"PING"]) is None
    c = X.Commands()
    stream = b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$5\r\nhello\r\n*1\r\n$4\r\nAUTH\r\n"
    names = []
    for i in range(0, len(stream), 3):  # split anywhere
        names += c.feed(stream[i:i + 3])
    assert names == [b"get", b"set", b"auth"]
    with pytest.raises(X.ProtocolError, match="inline"):
        X.Commands().feed(b"PING\r\nhello x\r\n")
    assert X.allowed("203.0.113.9", ["203.0.113.0/24"]) and not X.allowed("203.0.114.1", ["203.0.113.0/24"])
    assert X.allowed("::ffff:203.0.113.9", ["203.0.113.0/24"]) and not X.allowed("x", ["0.0.0.0/0"])
    assert not X.allowed("203.0.113.9", [])
    src = (ROOT / "control_plane/strata/cache/proxy.py").read_text()
    assert "ssl.TLSVersion.TLSv1_2" in src
    # Logs never carry a password or a command.
    assert not re.search(r"log\.\w+\([^)]*(password|creds\[1\]|args)", src)


# ---- the meter -------------------------------------------------------------------------------------------

def test_meter_records_usage_and_brings_back_users_a_restart_lost(cc, capp):
    from control_plane.models import UsageEvent

    p = _project(cc, capp)
    _enable(cc, capp, p)
    pid = p["pid"]
    for i in range(10):
        ok(cc, p, "SET", f"k{i}", "v" * 1000)
    S.meter_pass(capp.state.platform)
    row = cache_row(capp, pid)
    assert row.keys == 10 and 10_000 < row.used_bytes < 100_000 and row.measured_at is not None
    clock.advance(3600)
    S.meter_pass(capp.state.platform)
    with capp.state.platform.sessions() as db:
        units = {e.unit: e for e in db.scalars(select(UsageEvent).where(UsageEvent.project_id == pid,
                                                                          UsageEvent.service == "cache"))}
    assert {"cache.byte_hours", "cache.commands"} <= set(units)
    assert units["cache.commands"].quantity >= 10
    # A restart without persistence of ACL users: the next pass makes the user again.
    be(capp).admin("ACL", "DELUSER", pid)
    assert cmd(cc, p, "GET", "k1").status_code == 503
    S.meter_pass(capp.state.platform)
    assert ok(cc, p, "GET", "k1") == "v" * 1000
    # The controller runs it.
    clock.advance(60)
    run(capp, 2)
    assert cache_row(capp, pid).measured_at >= row.measured_at


def test_meter_sampling_beyond_exact_keys(monkeypatch):
    f = B.Fake("pw")
    monkeypatch.setattr(S, "EXACT_KEYS", 5)
    for i in range(200):
        f.admin("SET", f"p:{PID}:k{i}", "x" * 100)
    f.admin("SET", f"p:{OTHER}:k", "x")
    f.admin("SET", "_cp:ops:x", "1")
    per = S.measure(f)
    assert per[PID][0] == 200 and per[OTHER][0] == 1 and set(per) == {PID, OTHER}
    exact = sum(f.admin("MEMORY", "USAGE", f"p:{PID}:k{i}") for i in range(200))
    assert 0.5 * exact < per[PID][1] < 1.5 * exact


# ---- access rules, the canary --------------------------------------------------------------------------

def test_every_cache_route_has_an_access_rule(capp):
    from control_plane.access_rules import RULES

    from tests.test_access_matrix import app_routes

    routes = [(m, path) for m, path in app_routes(capp) if "/cache" in path]
    assert len(routes) == 9, routes
    for m, path in routes:
        assert (m, path) in RULES, (m, path)
    for path in ("/p/{ref}/cache/v1", "/p/{ref}/cache/v1/pipeline", "/p/{ref}/cache/v1/multi-exec"):
        r = RULES[("POST", path)]
        assert r.kind == "dataplane" and r.allowed == frozenset({"a_service_key"}), path
    for m, path in routes:
        if "/direct" in path:
            assert RULES[(m, path)].detail.startswith("owner"), path
    assert RULES[("GET", "/strata/v1/projects/{project_id}/cache")].detail.startswith("viewer")


@pytest.fixture
def canary(capp, cc):
    from control_plane import isolation_canary as IC

    def tick():
        capp.state.controller.run_until_idle(200)
        clock.advance(2)

    api = IC.Api(cc, sleep=lambda s: None, patience_s=0)
    creds = IC.setup(api, None, accounts=lambda e, p: IC.ensure_account(capp.state.platform.sessions, e, p),
                     tick=tick, log=lambda s: None)
    return IC, api, creds


def test_isolation_canary_probes_the_cache(canary):
    IC, api, creds = canary
    assert all(t["cache"] for t in creds["tenants"].values())
    rep = IC.run(api, creds)
    assert rep.passed, rep.lines()
    names = {o.probe for o in rep.outcomes if o.surface == IC.CACHE}
    assert {"cache.http.service_key", "cache.http.pipeline_service_key", "cache.http.anon_key",
            "cache.http.b_anon_key", "cache.raw.get", "cache.raw.mget", "cache.raw.copy", "cache.raw.keys",
            "cache.raw.scan_all", "cache.raw.scan_b_prefix", "cache.raw.randomkey", "cache.raw.eval",
            "cache.raw.info", "cache.raw.client_list"} == names
    assert all(c[IC.CACHE] for c in rep.controls.values()), rep.controls
    # Aimed at its own cache, the HTTP probes get in: a refusal from B means something.
    s = {k: IC.Side(k, dict(creds["tenants"][k])) for k in IC.SIDES}
    for x in s.values():
        IC.prepare(api, x, creds["engine"])
    for name, _, fn in IC.cache_probes(api, s["b"], s["b"]):
        if name.startswith("cache.http.service") or name.startswith("cache.http.pipeline"):
            assert fn()[0] == "breach", name


def test_a_cache_isolation_hole_is_a_breach(canary, monkeypatch):
    IC, api, creds = canary
    import control_plane.strata.cache.routes as R

    monkeypatch.setattr(R, "_caller", lambda *a, **k: None)  # any key opens any project's cache
    got = {o.probe for o in IC.run(api, creds).breaches}
    assert {"cache.http.service_key", "cache.http.anon_key", "cache.http.b_anon_key"} <= got, got
    monkeypatch.undo()
    monkeypatch.setattr(C, "prefixed", lambda argv, pid: list(argv))  # the API forgets the prefix
    rep = IC.run(api, creds)
    got = {o.probe for o in rep.breaches}
    assert "cache.raw.get" in got or not rep.passed, rep.lines()


def test_a_broken_cache_control_is_not_all_refused(canary):
    IC, api, creds = canary
    broken = json.loads(json.dumps(creds))
    for t in broken["tenants"].values():
        t["cache"] = True
    s = IC.Side("a", dict(broken["tenants"]["a"]))
    IC.prepare(api, s, broken["engine"])
    s.keys["service_role_key"] = "not-a-key"
    assert IC.controls(api, s, broken["engine"])[IC.CACHE] is False


# ---- metrics, alerts, the deploy ---------------------------------------------------------------------------

def test_metrics_alerts_runbook_and_scenarios(cc, capp):
    p = _project(cc, capp)
    _enable(cc, capp, p)
    S.meter_pass(capp.state.platform)
    metrics._cache.clear()
    text = cc.get("/metrics", headers=auth("mt")).text
    exported = {ln.split("{")[0].split(" ")[0] for ln in text.splitlines() if ln and not ln.startswith("#")}
    assert {"cp_strata_cache_offered", "cp_strata_cache_projects", "cp_strata_cache_used_bytes",
            "cp_strata_cache_errors", "cp_strata_cache_meter_age_seconds"} <= exported
    assert re.search(r'^cp_strata_cache_projects\{state="on"\} 1', text, re.M)
    assert re.search(r"^cp_strata_cache_offered 1", text, re.M)
    rules = yaml.safe_load((ROOT / "deploy/monitoring/rules/cache.yaml").read_text())["groups"][0]["rules"]
    names = {r["alert"] for r in rules}
    assert names == {"CPStrataCacheDown", "CPStrataCacheMemoryHigh", "CPStrataCacheMeterStale",
                     "CPStrataCacheUsersFailing"}
    used = {m for r in rules for m in re.findall(r"\b(cp_strata_cache_[a-z_]+)\b", r["expr"])}
    assert used and used <= exported, used - exported
    assert {r["labels"]["severity"] for r in rules} == {"page", "warning"}
    runbook = (ROOT / "docs/runbooks/strata-cache.md").read_text()
    for r in rules:
        assert r["annotations"]["runbook_url"].endswith("docs/runbooks/strata-cache.md")
        assert r["alert"] in runbook
        assert r["alert"] in (ROOT / "docs/runbooks/README.md").read_text()
    scen = (ROOT / "deploy/monitoring/tests/scenarios.yaml").read_text()
    for n in names:
        assert n in scen, n
    mon = (ROOT / "deploy/monitoring/k8s/monitoring.yaml").read_text()
    assert "job_name: strata-cache" in mon and "cp-cache" in mon


def test_cache_conf_holds_hashes_only(tmp_path):
    env = {**os.environ, "CACHE_ADMIN_PASSWORD": "a" * 30 + "-admin", "CACHE_PROXY_PASSWORD": "p" * 30 + "-proxy",
           "CACHE_EXPORTER_PASSWORD": "e" * 30 + "-exporter"}
    out = subprocess.run([sys.executable, str(ROOT / "deploy/aws/cache.py"), "conf", "1gb"], env=env,
                         capture_output=True, text=True, check=True).stdout
    for v in ("CACHE_ADMIN_PASSWORD", "CACHE_PROXY_PASSWORD", "CACHE_EXPORTER_PASSWORD"):
        assert env[v] not in out
        assert "#" + hashlib.sha256(env[v].encode()).hexdigest() in out
    lines = set(out.splitlines())
    assert {"databases 1", "appendonly yes", "appendfsync everysec", "maxmemory 1gb", "maxmemory-policy noeviction",
            "user default reset off", "enable-debug-command no", "enable-module-command no"} <= lines
    assert not any(">" in ln for ln in out.splitlines() if ln.startswith("user "))
    bad = subprocess.run([sys.executable, str(ROOT / "deploy/aws/cache.py"), "conf", "1gb"],
                         env={**env, "CACHE_PROXY_PASSWORD": "short"}, capture_output=True, text=True)
    assert bad.returncode != 0 and "short" not in bad.stderr + bad.stdout
    svc_ = json.loads(subprocess.run([sys.executable, str(ROOT / "deploy/aws/cache.py"), "service", "staging",
                                      "203.0.113.0/24"], capture_output=True, text=True, check=True).stdout)
    ann = svc_["metadata"]["annotations"]
    assert ann["service.beta.kubernetes.io/aws-load-balancer-scheme"] == "internet-facing"
    assert "preserve_client_ip.enabled=true" in ann["service.beta.kubernetes.io/aws-load-balancer-target-group-attributes"]
    assert svc_["spec"]["type"] == "LoadBalancer" and svc_["spec"]["loadBalancerSourceRanges"] == ["203.0.113.0/24"]


def test_manifest_images_pinned_non_root_read_only_resources():
    docs = [d for d in yaml.safe_load_all((ROOT / "deploy/aws/k8s/cache.yaml").read_text()) if d]
    kinds = {(d["kind"], d["metadata"]["name"]) for d in docs}
    assert {("Namespace", "cp-cache"), ("StatefulSet", "strata-cache"), ("Service", "strata-cache"),
            ("NetworkPolicy", "strata-cache"), ("Deployment", "cache-proxy"), ("NetworkPolicy", "cache-proxy")} <= kinds
    for d in docs:
        if d["kind"] not in ("StatefulSet", "Deployment"):
            continue
        pod = d["spec"]["template"]["spec"]
        assert pod["securityContext"]["runAsNonRoot"] and pod["automountServiceAccountToken"] is False
        for c in pod["containers"]:
            img = c["image"]
            assert img == "__IMAGE__" or re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", img), img
            sc = c["securityContext"]
            assert sc["readOnlyRootFilesystem"] and sc["allowPrivilegeEscalation"] is False
            assert sc["capabilities"]["drop"] == ["ALL"]
            assert c["resources"]["requests"]["memory"] and c["resources"]["limits"]["memory"]
    sts = next(d for d in docs if d["kind"] == "StatefulSet")
    assert sts["spec"]["volumeClaimTemplates"][0]["metadata"]["name"] == "data"
    np = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "strata-cache")
    assert np["spec"]["egress"] == [] and set(np["spec"]["policyTypes"]) == {"Ingress", "Egress"}
    # The same Valkey pin as the rest of the repository.
    pins = set(re.findall(r"valkey/valkey:[^\s\"']+", (ROOT / "deploy/aws/k8s/valkey.yaml").read_text()
                          + (ROOT / "deploy/aws/k8s/cache.yaml").read_text()))
    assert len(pins) == 1
    # The placeholders deploy.sh fills are known to the scanners.
    scan = (ROOT / "deploy/ci/security_scan.py").read_text()
    for ph in set(re.findall(r"__[A-Z_]+__", (ROOT / "deploy/aws/k8s/cache.yaml").read_text())):
        assert ph.strip("_") in scan, ph


def test_cache_pods_meet_the_cluster_admission_policies():
    """The admission policies for cp, cp-* and cnpg-system pods, checked on every pod cache.yaml
    adds (Valkey, its exporter, the TLS proxy): third-party images by digest, never :latest; CPU and
    memory requests; non-root; no privilege escalation; ALL capabilities dropped; a read-only root
    with writable paths on volumes; no host namespaces, ports or paths."""
    docs = [d for d in yaml.safe_load_all((ROOT / "deploy/aws/k8s/cache.yaml").read_text()) if d]
    pods = [d for d in docs if d["kind"] in ("StatefulSet", "Deployment", "DaemonSet", "Job", "CronJob", "Pod")]
    assert len(pods) == 2
    for d in pods:
        assert d["metadata"]["namespace"].startswith("cp-"), d["metadata"]["name"]
        pod = d["spec"]["template"]["spec"]
        for k in ("hostNetwork", "hostPID", "hostIPC"):
            assert not pod.get(k), (d["metadata"]["name"], k)
        assert all("hostPath" not in v for v in pod.get("volumes", []))
        writable = {v["name"] for v in pod.get("volumes", []) if "emptyDir" in v}
        writable |= {t["metadata"]["name"] for t in d["spec"].get("volumeClaimTemplates", [])}
        for c in pod.get("initContainers", []) + pod["containers"]:
            img = c["image"]
            # The proxy is the control-plane image (deploy.sh puts in its digest); everything else pinned here.
            if img != "__IMAGE__":
                assert re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", img) and ":latest" not in img, img
            sc = c["securityContext"]
            assert sc.get("runAsNonRoot", pod["securityContext"].get("runAsNonRoot")) is True
            assert sc.get("runAsUser", pod["securityContext"].get("runAsUser", 1)) != 0
            assert sc["allowPrivilegeEscalation"] is False and sc["readOnlyRootFilesystem"] is True
            assert sc["capabilities"]["drop"] == ["ALL"] and not sc["capabilities"].get("add")
            assert not sc.get("privileged")
            req = c["resources"]["requests"]
            assert req.get("cpu") and req.get("memory"), c["name"]
            assert all("hostPort" not in p for p in c.get("ports", []))
            for m in c.get("volumeMounts", []):
                assert m.get("readOnly") or m["name"] in writable, (c["name"], m)


def test_the_switch_chart_off_rehearsal_on_staging_off():
    vals = yaml.safe_load((ROOT / "deploy/helm/control-plane/values.yaml").read_text())
    assert vals["config"]["CP_STRATA_CACHE"] == "off"
    assert yaml.safe_load((ROOT / "deploy/aws/values-rehearsal.yaml").read_text())["config"]["CP_STRATA_CACHE"] == "on"
    assert yaml.safe_load((ROOT / "deploy/aws/values-staging.yaml").read_text())["config"]["CP_STRATA_CACHE"] == "off"
    tf = (ROOT / "deploy/aws/terraform/staging/strata_cache.tf").read_text()
    assert re.search(r'variable "enable_strata_cache" \{[^}]*default\s*=\s*false', tf, re.S)
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    assert 'strata_cache "$mode"' in sh and "CP_STRATA_CACHE=off" in sh
    # Passwords reach Valkey's config through the environment, never argv.
    assert re.search(r'CACHE_ADMIN_PASSWORD="\$admin" .*\\\n\s+python3 "\$HERE/cache.py" conf', sh)


def test_the_switch_reads_on_and_off(monkeypatch):
    from control_plane.config import Settings

    monkeypatch.delenv("CP_STRATA_CACHE", raising=False)
    assert Settings.from_env().strata_cache is False
    for v, want in (("on", True), ("off", False), ("ON", True), ("1", True), ("no", False)):
        monkeypatch.setenv("CP_STRATA_CACHE", v)
        assert Settings.from_env().strata_cache is want, v
    monkeypatch.setenv("CP_STRATA_CACHE_PASSWORD", "never-in-repr-0001")
    assert "never-in-repr-0001" not in repr(Settings.from_env())


def test_threat_model_rows_name_tests_that_exist():
    doc = (ROOT / "docs/threat-model.md").read_text()
    rows = [ln for ln in doc.splitlines() if ln.startswith("| TM-CACHE-")]
    assert [r.split(" | ")[0][2:] for r in rows] == [f"TM-CACHE-{i}" for i in range(1, len(rows) + 1)]
    assert len(rows) >= 6
    here = set(re.findall(r"^def (test_\w+)", Path(__file__).read_text()
                          + (ROOT / "tests/test_strata_cache_isolation.py").read_text(), re.M))
    for r in rows:
        named = re.findall(r"`(test_\w+)`", r)
        assert named and all(n in here for n in named), r[:16]
