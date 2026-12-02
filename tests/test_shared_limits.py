"""Limits and caches shared by the region's replicas (control_plane/shared.py, TM-VALKEY-*).

Every contract test runs against both backends: this process's own state (no CP_VALKEY_URL) and
a real Valkey (or Redis) server, given as CP_TEST_VALKEY_URL (and CP_TEST_VALKEY_TOKEN for its
AUTH token); without one the Valkey cases skip. Two limiter objects stand for two API pods: with
Valkey they draw on one bucket, window or set of slots; without it each has its own.
"""
import dataclasses
import logging
import os
import re
import socket
import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from control_plane import create_app, shared
from control_plane.limits import AnonymousLimiter

VALKEY_URL = os.environ.get("CP_TEST_VALKEY_URL", "")
VALKEY_TOKEN = os.environ.get("CP_TEST_VALKEY_TOKEN", "")
needs_valkey = pytest.mark.skipif(not VALKEY_URL, reason="needs a Valkey server (CP_TEST_VALKEY_URL)")
ROOT = Path(__file__).resolve().parents[1]


def _valkey():
    return shared.Valkey(VALKEY_URL, VALKEY_TOKEN)


@pytest.fixture(autouse=True)
def _reset():
    yield
    shared.use(None)


@pytest.fixture(params=["local", "valkey"])
def backend(request):
    """Which backend the limiters use; each Valkey test gets a region of its own (its key prefix)."""
    if request.param == "valkey":
        if not VALKEY_URL:
            pytest.skip("needs a Valkey server (CP_TEST_VALKEY_URL)")
        shared.use(_valkey(), region=f"t{uuid.uuid4().hex[:10]}")
    else:
        shared.use(None)
    return request.param


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---- the contract, on both backends ----------------------------------------------------------------------

def test_token_bucket_takes_refills_and_two_pods_share_it(backend):
    a, b = shared.Bucket("t.bucket"), shared.Bucket("t.bucket")  # two pods
    taken = [(a if i % 2 else b).take("ten_1|r|read", 4, 0.001)[0] for i in range(6)]
    if backend == "valkey":
        assert taken == [True] * 4 + [False] * 2
        assert b.level("ten_1|r|read", 4, 0.001) < 1
    else:
        assert taken == [True] * 6  # each pod has its own 4
        assert a.take("ten_1|r|read", 4, 0.001)[0] and not a.take("ten_1|r|read", 4, 0.001)[0]
    ok, left = a.take("ten_2|r|read", 2, 1000.0)
    assert ok and 0 <= left <= 1


def test_token_bucket_refills_with_time(backend):
    a = shared.Bucket("t.refill")
    assert [a.take("k", 1, 20.0)[0] for _ in range(2)] == [True, False]
    time.sleep(0.12)  # 20 a second: refilled
    assert a.take("k", 1, 20.0)[0]


def test_sliding_window_and_two_pods(backend):
    a, b = shared.Window("t.window"), shared.Window("t.window")
    got = [(a if i % 2 else b).take("prj_1", 3, 60) for i in range(7)]
    assert got == ([True] * 3 + [False] * 4 if backend == "valkey" else [True] * 6 + [False])
    w = shared.Window("t.window2")
    assert [w.take("p", 2, 0.2) for _ in range(3)] == [True, True, False]
    time.sleep(0.25)
    assert w.take("p", 2, 0.2)


def test_fixed_window_counter(backend):
    a, b = shared.Counter("t.count"), shared.Counter("t.count")
    assert [a.incr("k", 0.3), a.incr("k", 0.3)] == [1, 2]
    assert b.incr("k", 0.3) == (3 if backend == "valkey" else 1)
    time.sleep(0.35)
    assert a.incr("k", 0.3) == 1


def test_semaphore_slots_are_shared_and_expire_after_their_ttl(backend):
    a, b = shared.Semaphore("t.sem"), shared.Semaphore("t.sem")
    s1 = a.acquire("prj_1", 2, 0.3)
    s2 = a.acquire("prj_1", 2, 0.3)
    assert s1 and s2 and a.acquire("prj_1", 2, 0.3) is None
    other = b.acquire("prj_1", 2, 0.3)
    assert (other is None) if backend == "valkey" else (other is not None)
    if other is not None:
        other.release()
    s1.release()  # a released slot is free at once
    s3 = a.acquire("prj_1", 2, 0.3)
    assert s3 is not None and a.held("prj_1") == 2
    # A holder that dies (never releases) loses its slots after the TTL.
    time.sleep(0.35)
    assert a.held("prj_1") == 0
    assert a.acquire("prj_1", 2, 0.3) is not None


def test_semaphore_renew_keeps_a_slot_and_waiting_gets_a_freed_one(backend):
    sem = shared.Semaphore("t.renew")
    s = sem.acquire("u", 1, 0.3)
    for _ in range(3):
        time.sleep(0.15)
        assert s.renew()
    assert sem.acquire("u", 1, 0.3) is None  # still held: renewed past its first TTL
    s.release()
    assert not s.renew()  # released: gone
    with sem.hold("v", 1, 5.0) as first:
        assert first is not None
        t0 = time.monotonic()
        assert sem.acquire("v", 1, 5.0, wait_s=0.2) is None
        assert 0.15 < time.monotonic() - t0 < 1.5
    with sem.hold("v", 1, 5.0) as again:
        assert again is not None


def test_cache_get_set_ttl_and_delete(backend):
    a, b = shared.Cache("t.cache"), shared.Cache("t.cache")
    assert a.get("prj_1") is None
    a.set("prj_1", {"tools": ["x"], "n": 2}, 0.3)
    assert a.get("prj_1") == {"tools": ["x"], "n": 2}
    assert b.get("prj_1") == ({"tools": ["x"], "n": 2} if backend == "valkey" else None)
    a.delete("prj_1")
    assert a.get("prj_1") is None and b.get("prj_1") is None
    a.set("prj_2", [1], 0.2)
    time.sleep(0.25)
    assert a.get("prj_2") is None


def test_a_cache_entry_too_large_for_valkey_stays_in_its_process(backend, monkeypatch):
    monkeypatch.setattr(shared, "MAX_VALUE_BYTES", 200)
    a, b = shared.Cache("t.big"), shared.Cache("t.big")
    a.set("prj_1", "x" * 500, 5)
    assert a.get("prj_1") == "x" * 500 and b.get("prj_1") is None


def test_anonymous_limiter_is_shared_by_every_pod(backend):
    one, two = AnonymousLimiter(3, 0.001, name="t.anon"), AnonymousLimiter(3, 0.001, name="t.anon")
    got = [(one if i % 2 else two).allow("203.0.113.7") for i in range(6)]
    assert got == ([True] * 3 + [False] * 3 if backend == "valkey" else [True] * 6)
    # Another endpoint's limiter (another name) has its own buckets.
    assert AnonymousLimiter(3, 0.001, name="t.anon2").allow("203.0.113.7")


def test_the_feature_limiters_use_the_shared_backend(backend):
    """The terminal's command rate, the AWS window, Teradata's and Enterprise MCP's project slots."""
    from control_plane.strata.aws import routes as AR
    from control_plane.strata.teradata import emcp
    from control_plane.strata.terminal import routes as TR

    pod2 = TR._Rate("term.cmds")
    hits = [(TR.rate if i % 2 else pod2).take(f"usr_{backend}") for i in range(TR.COMMANDS_PER_MINUTE + 2)]
    if backend == "valkey":
        assert hits.count(True) == TR.COMMANDS_PER_MINUTE
    else:
        assert all(hits)
    TR.rate.hits.clear()
    pod2_aws = shared.Window("aws")
    n = sum((AR._limits if i % 2 else pod2_aws).take("call:prj_x", 3, 60) for i in range(6))
    assert n == (3 if backend == "valkey" else 6)
    AR._limits.hits.clear()
    pod2_emcp = shared.Semaphore("emcp.call")
    with emcp.slot("prj_s"), emcp.slot("prj_s"):
        s = pod2_emcp.acquire("prj_s", emcp.PER_PROJECT, 5)
        assert (s is None) if backend == "valkey" else (s is not None)
        if s:
            s.release()


# ---- across real app instances (two pods of one region) ---------------------------------------------------

@needs_valkey
def test_two_api_pods_share_the_management_api_buckets_through_valkey(tmp_path, settings):
    """LIM-01 with Valkey: two replicas draw on one bucket in Valkey (the metadata store's
    RateBucket table stays empty), and the limits endpoint reads it."""
    from control_plane.models import RateBucket, Tenant
    from tests.conftest import Dev

    db = settings.database_url if settings.database_url != "sqlite://" else f"sqlite:///{tmp_path / 'shared.db'}"
    s = dataclasses.replace(settings, database_url=db, read_burst=10, read_refill=0.001,
                            valkey_url=VALKEY_URL, valkey_token=VALKEY_TOKEN)
    a, b = TestClient(create_app(s)), TestClient(create_app(s))
    with a, b:
        r = a.post("/v1/signup", json={"email": f"{uuid.uuid4().hex[:6]}@example.com", "name": "D"},
                   headers={"Idempotency-Key": uuid.uuid4().hex})
        dev = Dev(a, r.json())
        codes = [(a if i % 2 else b).get("/v1/whoami", headers=dev.h).status_code for i in range(14)]
        assert codes.count(200) == 10 and codes[10:] == [429] * 4, codes
        r = b.get("/v1/whoami", headers=dev.h)
        assert r.status_code == 429 and r.json()["error"]["scope"].endswith("/read")
        assert int(r.headers["Retry-After"]) >= 1 and "Retry after" in r.json()["error"]["next_step"]
        assert a.get("/healthz").json()["shared_limits"] == "valkey"
        with a.app.state.platform.sessions() as d:
            assert d.query(RateBucket).count() == 0
            t = d.get(Tenant, dev.tenant_id)
            assert b.app.state.ratelimiter.available(t, s.region, "read") < 1
            assert b.app.state.ratelimiter.available(t, s.region, "change") == s.change_burst


# ---- when Valkey is configured but down (the fail-safe policy) ------------------------------------------

def test_valkey_down_falls_back_to_each_pods_own_limits_quickly_and_says_so(settings, caplog, monkeypatch):
    """Never open, never down: an unreachable Valkey makes each limiter use this process's own
    state (today's per-process limits), after one short timeout; then Valkey isn't asked again
    for RETRY_AFTER_S; one warning a minute at most; healthz and /metrics say so."""
    port = _closed_port()
    url, token = f"redis://default:s3cret-pw@127.0.0.1:{port}/0", "tok-never-logged-123"
    s = dataclasses.replace(settings, valkey_url=url, valkey_token=token, metrics_token="m-token")
    caplog.set_level(logging.WARNING)
    with TestClient(create_app(s)) as c:
        lim = AnonymousLimiter(3, 0.001, name="t.down")
        t0 = time.monotonic()
        assert lim.allow("198.51.100.1")
        assert time.monotonic() - t0 < 1.0  # connect timeout 200 ms, not seconds
        assert [lim.allow("198.51.100.1") for _ in range(3)] == [True, True, False]  # still limited
        sem = shared.Semaphore("t.down")
        held = sem.acquire("p", 1, 5)
        assert held is not None and sem.acquire("p", 1, 5) is None
        held.release()
        assert shared.status()["mode"] == "fallback"
        assert c.get("/healthz").status_code == 200 and c.get("/healthz").json()["shared_limits"] == "fallback"
        from control_plane import metrics

        metrics._cache.clear()
        m = c.get("/metrics", headers={"Authorization": "Bearer m-token"}).text
        assert "cp_shared_limits_fallback 1" in m
        # Once RETRY_AFTER_S has passed it is asked again (and fails again), still at most one warning.
        monkeypatch.setattr(shared._state, "down_until", 0.0)
        assert lim.allow("198.51.100.2")
    warnings = [r for r in caplog.records if r.name == "control_plane.shared"]
    assert len(warnings) == 1, [r.getMessage() for r in warnings]
    text = caplog.text
    assert "s3cret-pw" not in text and token not in text and str(port) not in text


def test_valkey_lost_while_a_slot_is_held_never_fails_the_request(backend, monkeypatch):
    sem = shared.Semaphore("t.lost")
    held = sem.acquire("p", 1, 5)
    assert held is not None

    def boom(*a, **k):
        raise shared.Unavailable("ConnectionError")

    monkeypatch.setattr(held.backend, "release", boom)
    monkeypatch.setattr(held.backend, "renew", boom)
    assert held.renew() is True  # can't tell: it keeps going, the TTL is the backstop
    held.release()  # no exception


def test_management_api_bucket_falls_back_to_the_metadata_store_when_valkey_is_down(settings, signup, client):
    """LIM-01: with Valkey unreachable the buckets are the regional store's again (still shared)."""
    port = _closed_port()
    app = client.app
    shared.configure(dataclasses.replace(settings, valkey_url=f"redis://127.0.0.1:{port}/0"))
    rl = app.state.ratelimiter
    rl.s = dataclasses.replace(rl.s, read_burst=3, read_refill=0.001)
    dev = signup()
    codes = [client.get("/v1/whoami", headers=dev.h).status_code for _ in range(5)]
    assert 429 in codes
    from control_plane.models import RateBucket

    with app.state.platform.sessions() as d:
        assert d.get(RateBucket, f"{dev.tenant_id}|{settings.region}|read") is not None


def test_without_valkey_nothing_changes():
    """No CP_VALKEY_URL: everything is this process's own, and healthz says "local"."""
    shared.use(None)
    assert shared.remote() is None and shared.status()["mode"] == "local"


# ---- keys, values, secrets --------------------------------------------------------------------------------

@needs_valkey
def test_keys_are_prefixed_per_region_hold_ids_only_and_no_secret():
    region = f"t{uuid.uuid4().hex[:10]}"
    v = _valkey()
    shared.use(v, region=region)
    AnonymousLimiter(3, 1, name="t.keys").allow("203.0.113.9")
    shared.Window("t.keys").take("prj_0123456789abcdef0123", 5, 60)
    shared.Semaphore("t.keys").acquire("usr_1", 2, 5)
    shared.Cache("t.keys").set("prj_1", {"n": 1}, 5)
    shared.Window("t.keys").take("evil\r\nFLUSHALL\r\n" + "x" * 5000, 5, 60)  # an odd caller-chosen key
    keys = [k.decode() for k in v.client.scan_iter(match=f"cp:{region}:*")]
    assert len(keys) == 5, keys
    assert all(k.startswith(f"cp:{region}:t.keys:") and len(k) < 120 for k in keys), keys
    assert any(k.endswith(":prj_0123456789abcdef0123") for k in keys)
    joined = " ".join(keys) + " ".join(str(v.client.dump(k)) for k in keys)
    assert "203.0.113.9" not in joined  # client addresses are hashed
    assert "FLUSHALL" not in joined and "\n" not in " ".join(keys)
    for secret in (VALKEY_TOKEN, "s3cret"):
        assert not secret or secret not in joined


@needs_valkey
def test_a_cache_entry_strata_did_not_write_is_ignored():
    """Cache poisoning: an entry written straight into Valkey (no valid MAC) is a miss."""
    region = f"t{uuid.uuid4().hex[:10]}"
    v = _valkey()
    shared.use(v, region=region)
    c = shared.Cache("t.mac")
    c.set("prj_1", {"read_only": False}, 30)
    key = shared.key_for("t.mac", "prj_1")
    mac, _, body = v.client.get(key).partition(b".")
    v.client.set(key, mac + b"." + body.replace(b"false", b"true"))
    assert c.get("prj_1") is None
    v.client.set(key, b'{"read_only":true}')
    assert c.get("prj_1") is None


def test_keys_of_odd_or_personal_values_are_hashed():
    shared.use(None, region="use1")
    assert shared.key_for("aws", "call:prj_1") == "cp:use1:aws:call:prj_1"
    k = shared.key_for("aws", "x\r\nDEL *")
    assert k.startswith("cp:use1:aws:h.") and "\n" not in k
    assert "10.0.0.1" not in shared.key_for("anon", "10.0.0.1", hashed=True)
    with pytest.raises(ValueError):
        shared.Window("Bad Name")


def test_the_url_and_token_never_reach_repr_or_logs():
    from control_plane.config import Settings
    from control_plane.observability import redact

    s = Settings(valkey_url="rediss://:tok-123456@cache.example:6379/0", valkey_token="tok-123456")
    assert "tok-123456" not in repr(s)
    for u in ("rediss://:tok-123456@cache.example:6379/0", "redis://default:tok-123456@cache.example:6379",
              "valkeys://user:tok-123456@cache.example"):
        assert "tok-123456" not in redact(f"could not connect to {u}"), u


def test_from_env_reads_the_url_and_token(monkeypatch):
    from control_plane.config import Settings

    monkeypatch.setenv("CP_VALKEY_URL", " rediss://cache.example:6379/0 ")
    monkeypatch.setenv("CP_VALKEY_TOKEN", "tok")
    s = Settings.from_env()
    assert (s.valkey_url, s.valkey_token) == ("rediss://cache.example:6379/0", "tok")


def test_every_tm_valkey_row_names_tests_that_exist():
    doc = (ROOT / "docs" / "threat-model.md").read_text()
    rows = [ln for ln in doc.splitlines() if ln.startswith("| TM-VALKEY-")]
    assert [r.split(" | ")[0][2:] for r in rows] == [f"TM-VALKEY-{i}" for i in range(1, len(rows) + 1)]
    assert len(rows) >= 4
    here = set(re.findall(r"^def (test_\w+)", Path(__file__).read_text(), re.M))
    for r in rows:
        named = re.findall(r"`(test_\w+)`", r)
        assert named and all(n in here for n in named), r[:16]


# ---- the deployment ---------------------------------------------------------------------------------------

def test_terraform_valkey_is_private_tls_only_with_a_token_and_encrypted():
    from tests.test_threat_model_infra import _blocks

    tf = (ROOT / "deploy/aws/terraform/modules/region/valkey.tf").read_text()
    rg = _blocks(tf, "resource", "aws_elasticache_replication_group")["valkey"]
    for line in ('engine               = "valkey"', "count                = var.enable_valkey ? 1 : 0",
                 "transit_encryption_enabled = true", 'transit_encryption_mode    = "required"',
                 "auth_token                 = random_password.valkey[0].result",
                 "at_rest_encryption_enabled = true", "kms_key_id                 = aws_kms_key.this.arn"):
        assert line in rg, line
    # Only the EKS nodes' security group, on 6379 only; no CIDR anywhere.
    rule = _blocks(tf, "resource", "aws_vpc_security_group_ingress_rule")["valkey_from_nodes"]
    assert "referenced_security_group_id = module.eks.node_security_group_id" in rule
    assert "from_port                    = 6379" in rule and "to_port                      = 6379" in rule
    assert "cidr" not in "".join(_blocks(tf, "resource", "aws_security_group").values()) + rule
    assert "subnet_ids  = module.vpc.private_subnets" in tf and 'value = "noeviction"' in tf
    # The token is a sensitive output only; staging puts it in the credentials secret, never the
    # deploy config.
    out = (ROOT / "deploy/aws/terraform/modules/region/outputs.tf").read_text()
    assert re.search(r'output "valkey_token" \{\s*value\s*= one\(random_password\.valkey\[\*\]\.result\)\s*'
                     r'sensitive = true', out)
    staging = (ROOT / "deploy/aws/terraform/staging/valkey.tf").read_text()
    assert re.search(r'variable "enable_valkey" \{[^}]*default     = true', staging)
    cfg = staging[staging.index("valkey_config = {"):staging.index("valkey_credentials")]
    assert "token" not in cfg.lower() and "url" not in cfg.lower()
    main = (ROOT / "deploy/aws/terraform/staging/main.tf").read_text()
    assert "jsonencode(merge(local.credentials, local.valkey_credentials))" in main
    assert main.count("enable_valkey         = var.enable_valkey") == 2  # both regions


def test_deploy_puts_the_valkey_address_and_token_in_the_secret_never_argv():
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    line = "printf 'CP_VALKEY_URL=%s\\nCP_VALKEY_TOKEN=%s\\n' \"$valkey\" \"$valkey_token\""
    env_file = sh[sh.index("  env_file() {"):sh.index("kubectl create secret generic cp-secrets")]
    assert line in env_file
    assert "CP_VALKEY_TOKEN" not in sh.replace(line, "")  # nowhere else: not a --set, not an argument
    standin = sh[sh.index("valkey_standin() {"):sh.index("# Rehearsal only: a one-instance CloudNativePG")]
    assert "--from-file=valkey.conf=<(printf 'requirepass %s" in standin and "--from-literal" not in standin
    assert "--set-string \"podAnnotations.shared-limits=$vk_sum\"" in sh  # a hash, not the address
    k8s = (ROOT / "deploy/aws/k8s/valkey.yaml").read_text()
    assert "requirepass" not in k8s and "secretName: cp-valkey" in k8s


def test_every_valkey_image_is_the_same_pin_by_tag_and_digest():
    files = [ROOT / ".github/workflows/test.yml", ROOT / "deploy/aws/k8s/valkey.yaml", ROOT / "deploy/ci/valkey.yaml"]
    pins = {m for f in files for m in re.findall(r"image: (valkey/valkey\S*)", f.read_text())}
    assert len(pins) == 1, pins
    pin = pins.pop()
    assert re.fullmatch(r"valkey/valkey:8\.\d+\.\d+(-alpine)?@sha256:[0-9a-f]{64}", pin), pin
    wf = (ROOT / ".github/workflows/test.yml").read_text()
    assert "deploy/aws/k8s deploy/ci/valkey.yaml" in wf  # the security job scans it
    assert "CP_TEST_VALKEY_URL" in wf


# ---- TM-VALKEY-6: the per-address limiter never blocks the event loop ---------------------------------------

class _FakeValkey:
    """A Valkey client that answers every script with "taken" after `delay` seconds (under the
    250 ms read timeout, so no fallback), and keeps plain keys in a dict."""

    def __init__(self, delay: float = 0.0):
        self.delay, self.calls, self.data = delay, 0, {}

    def register_script(self, src):
        def run(keys, args):
            self.calls += 1
            time.sleep(self.delay)
            return [1, "5"]
        return run

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, px=None):
        self.data[key] = value

    def delete(self, key):
        self.data.pop(key, None)

    def close(self):
        pass


async def _take_async(lim, key, n):
    return [await lim.allow_async(key) for _ in range(n)]


def test_a_slow_valkey_never_stalls_other_requests_on_the_pod(settings):
    """Anonymous POSTs wait for Valkey in worker threads: /healthz answers meanwhile."""
    import asyncio

    import httpx

    app = create_app(settings)
    with TestClient(app):
        shared.use(shared.Valkey("redis://x", client=_FakeValkey(delay=0.2)), region="t")

        async def go():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
                t0 = time.perf_counter()

                async def health():
                    await asyncio.sleep(0.01)
                    r = await c.get("/healthz")
                    return r.status_code, time.perf_counter() - t0 - 0.01
                res = await asyncio.gather(*[c.post("/v1/signup", json={}) for _ in range(5)], health())
                return res[-1]
        status, waited = asyncio.run(go())
    assert status == 200
    assert waited < 0.1, f"/healthz waited {waited:.2f}s behind anonymous POSTs' Valkey calls"


def test_anonymous_limiter_refuses_a_flood_here_without_asking_valkey():
    import asyncio

    fake = _FakeValkey()  # Valkey always says yes: only this pod's own bucket can refuse
    shared.use(shared.Valkey("redis://x", client=fake), region="t")
    lim = AnonymousLimiter(3, 0.001, name="t.flood")
    assert [lim.allow("203.0.113.8") for _ in range(10)] == [True] * 3 + [False] * 7
    assert fake.calls == 3  # the 7 refused never reached Valkey
    got = asyncio.run(_take_async(AnonymousLimiter(2, 0.001, name="t.flood2"), "203.0.113.9", 6))
    assert got == [True] * 2 + [False] * 4 and fake.calls == 5


def test_anonymous_limiter_without_valkey_is_unchanged():
    import asyncio

    shared.use(None)
    lim = AnonymousLimiter(2, 0.001, name="t.plain")
    assert [lim.allow("a") for _ in range(3)] == [True, True, False]
    assert asyncio.run(_take_async(lim, "b", 3)) == [True, True, False]
    assert set(lim._b) == {"a", "b"}


def test_no_async_code_calls_the_blocking_limiter():
    """Every per-address limit taken in async code awaits the thread-pool version (TM-VALKEY-6)."""
    import ast

    blocking = {"allow", "_anon_limit", "_project_sync"}
    found = []
    for path in (ROOT / "control_plane").rglob("*.py"):
        for fn in ast.walk(ast.parse(path.read_text())):
            if not isinstance(fn, ast.AsyncFunctionDef):
                continue
            todo = list(fn.body)
            while todo:
                n = todo.pop()
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    continue
                if isinstance(n, ast.Call):
                    f = n.func
                    name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", None)
                    # (the terminal's redaction `self.allow()` and allow_async's own thread call aren't limiters' takes)
                    if name in blocking and ast.unparse(f) != "self.allow":
                        found.append(f"{path.relative_to(ROOT)}:{n.lineno} {fn.name}")
                todo.extend(ast.iter_child_nodes(n))
    assert not found, found


# ---- TM-VALKEY-7: a sealed cache entry expires with its signed time -------------------------------------

def test_a_sealed_cache_entry_replayed_past_its_ttl_is_a_miss(monkeypatch):
    import hashlib
    import hmac

    fake = _FakeValkey()
    shared.use(shared.Valkey("redis://x", client=fake), region="t")
    c = shared.Cache("t.exp")
    c.set("prj_1", {"read_only": True}, 60)
    key = shared.key_for("t.exp", "prj_1")
    sealed = fake.data[key]
    assert c.get("prj_1") == {"read_only": True}
    now = time.time()
    monkeypatch.setattr(shared.time, "time", lambda: now + 61)
    fake.data[key] = sealed  # written back with no TTL by someone holding the Valkey token
    assert fake.data[key] == sealed and c.get("prj_1") is None
    # An entry sealed without an expiry (an older release's) is a miss too.
    monkeypatch.setattr(shared.time, "time", lambda: now)
    body = b'{"read_only":true}'
    mac = hmac.new(shared._state.mac_key, key.encode() + b"\0" + body, hashlib.sha256).hexdigest().encode()
    fake.data[key] = mac + b"." + body
    assert c.get("prj_1") is None


def test_a_tool_catalog_older_than_its_ttl_is_never_served(monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from control_plane.strata.teradata import emcp

    shared.use(None)
    old = emcp.Catalog(tools=[], skipped=0, server={"v": "old"}, protocol=None, capabilities={},
                       fetched_at=time.time() - 10 * emcp.CACHE_TTL_S)
    new = emcp.Catalog(tools=[], skipped=0, server={"v": "new"}, protocol=None, capabilities={})
    monkeypatch.setattr(emcp, "load", lambda db, platform, pid: (object(), "tok"))
    monkeypatch.setattr(emcp, "_fingerprint", lambda row: "fp")
    monkeypatch.setattr(emcp.Config, "of", staticmethod(lambda row: object()))
    monkeypatch.setattr(emcp, "slot", lambda pid: nullcontext())
    monkeypatch.setattr(emcp, "fetch", lambda cfg, token, allow_private: new)
    db = SimpleNamespace(commit=lambda: None)
    platform = SimpleNamespace(settings=SimpleNamespace(allow_private_webhooks=False))
    try:
        emcp._tools.set("prj_stale", ("fp", old), emcp.CACHE_TTL_S)  # the cache still holds it
        assert emcp.catalog(platform, db, "prj_stale") is new
        assert emcp.catalog(platform, db, "prj_stale") is new  # the fresh one, now from the cache
    finally:
        emcp.forget("prj_stale")
