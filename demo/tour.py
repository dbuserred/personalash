"""A guided tour of the control plane, for a live demo.

    python demo/tour.py                 # every chapter, pausing between them
    python demo/tour.py pitr keys       # chosen chapters (earlier state is reused or rebuilt)
    python demo/tour.py --auto          # no pauses; exits non-zero if any check fails (CI)
    python demo/tour.py --list

It is a client like any other: every step is a call to the published API (through the Python SDK),
a Postgres connection with the credentials the API hands out, or, for the customer-managed key
chapter, a call to the customer's own Vault. Nothing reaches into the control plane's internals.

Environment (defaults suit `demo/demo.sh`, which runs this inside the compose network):
    CP_URL            the API                              http://localhost:8080
    CP_ADMIN_TOKEN    the operator bootstrap token         demo-admin
    DEMO_PUBLIC_URL   the API as the presenter's browser sees it (for printed links)
    DEMO_PG_ADDR      host:port this tour uses to reach Postgres, when it differs from the address
                      the API gives customers (inside compose: mercury:5432)
    VAULT_ADDR        the customer's Vault, as this tour reaches it
    VAULT_ADDR_FOR_CP the same Vault as the control plane reaches it (default: VAULT_ADDR)
    VAULT_TOKEN       the customer's Vault admin token     demo-root
    DEMO_MAILPIT_URL  Mailpit's API, to show and follow the verification email
    DEMO_STATE        where chapters keep what later chapters need
"""
from __future__ import annotations

import argparse
import json
import re
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx

from control_plane.sdk import ApiError, Client

CP_URL = os.environ.get("CP_URL", "http://localhost:8080").rstrip("/")
PUBLIC_URL = os.environ.get("DEMO_PUBLIC_URL", CP_URL).rstrip("/")
ADMIN_TOKEN = os.environ.get("CP_ADMIN_TOKEN", "demo-admin")
# Set when the tour's output is kept somewhere others can read (a CI log): credentials are shown
# shortened, never in full. "operator" (a live demo on a shared screen, `deploy.sh demo`) shows the
# test tenants' tokens, for signing in to the console, but never the platform operator token.
_HIDE = os.environ.get("CP_TOUR_HIDE_SECRETS", "")
HIDE_SECRETS = _HIDE not in ("", "0", "operator")
HIDE_OPERATOR = HIDE_SECRETS or _HIDE == "operator"


def shown(secret: str | None) -> str | None:
    """A credential as the tour prints it: in full for a presenter, shortened in a CI log."""
    if not secret or not HIDE_SECRETS:
        return secret
    return secret[:12] + "… (hidden; run the tour by hand to see it)"


def shown_uri(uri: str) -> str:
    if not HIDE_SECRETS:
        return uri
    from urllib.parse import urlsplit, urlunsplit

    u = urlsplit(uri)
    netloc = u.netloc
    if "@" in netloc:
        cred, host = netloc.rsplit("@", 1)
        netloc = f"{cred.split(':', 1)[0]}:***@{host}"
    return urlunsplit((u.scheme, netloc, u.path, u.query, u.fragment))
PG_ADDR = os.environ.get("DEMO_PG_ADDR", "")
VAULT_ADDR = os.environ.get("VAULT_ADDR", "http://localhost:8200").rstrip("/")
VAULT_FOR_CP = os.environ.get("VAULT_ADDR_FOR_CP", VAULT_ADDR).rstrip("/")
VAULT_TOKEN = os.environ.get("VAULT_TOKEN", "demo-root")
MAILPIT = os.environ.get("DEMO_MAILPIT_URL", "").rstrip("/")
STATE = Path(os.environ.get("DEMO_STATE", ".demo-state.json"))

# ---------------------------------------------------------------- presentation

TTY = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if TTY else s


bold = lambda s: _c("1", s)  # noqa: E731
dim = lambda s: _c("2", s)  # noqa: E731
green = lambda s: _c("32", s)  # noqa: E731
yellow = lambda s: _c("33", s)  # noqa: E731
cyan = lambda s: _c("36", s)  # noqa: E731
red = lambda s: _c("31", s)  # noqa: E731

FAILURES: list[str] = []


def chapter(n: int, title: str, reqs: str, pitch: str) -> None:
    print()
    print(bold(cyan(f"━━ {n}. {title} ")) + dim(f" {reqs}"))
    print(dim(pitch))


def step(s: str) -> None:
    print(f"  {cyan('▸')} {s}")


def ok(s: str) -> None:
    print(f"    {green('✓')} {s}")


def note(s: str) -> None:
    print(f"    {dim(s)}")


def refused(e: ApiError, what: str = "refused") -> None:
    reason = " ".join(str(e).split(": ", 1)[-1].split(" (next step")[0].split())
    if len(reason) > 100 and " (" in reason:  # keep the sentence, drop the key service's raw detail
        reason = reason.split(" (", 1)[0]
    # ⊘, not ✗: a refusal the tour expects (a guardrail doing its job). A failed check is ✗ FAILED.
    print(f"    {yellow('⊘')} {what}: {bold(e.code)} — {reason[:150]}")
    if e.next_step:
        print(f"      {dim('next step:')} {e.next_step}")


def check(cond: bool, s: str) -> None:
    if cond:
        ok(s)
    else:
        print(f"    {red('✗ FAILED:')} {s}")
        FAILURES.append(s)


def secs(t0: float) -> str:
    return bold(f"{time.perf_counter() - t0:.2f} s")


# ---------------------------------------------------------------- clients

def admin() -> Client:
    return Client(CP_URL, ADMIN_TOKEN, client_name="demo-tour")


def as_user(token: str) -> Client:
    return Client(CP_URL, token, client_name="demo-tour")


def wait_op(c: Client, op_id: str, timeout: float = 120) -> dict:
    return c.operations.wait(op_id, timeout=timeout, poll=0.25)


def pg(uri: str):
    """Connect with the URI the API gave out; inside compose, reach the same server by its service
    name (the URI names the port published to the Mac)."""
    import psycopg

    if PG_ADDR:
        from urllib.parse import urlsplit, urlunsplit

        u = urlsplit(uri)
        userinfo = u.netloc.rsplit("@", 1)[0]
        uri = urlunsplit((u.scheme, f"{userinfo}@{PG_ADDR}", u.path, u.query, u.fragment))
    return psycopg.connect(uri, connect_timeout=5)


def _pg_reason(exc: Exception) -> str:
    text = " ".join(str(exc).split())
    return text[text.find("FATAL:"):][:110] if "FATAL:" in text else text[:110]


def creds(c: Client, pid: str, ep: str, wake: bool = True) -> dict:
    """The endpoint's credentials. With `wake`, connect through the connection layer first, as a real
    client's first connection would, so an endpoint that scaled to zero while the presenter talked
    is running again."""
    out = c.request("POST", f"/v1/projects/{pid}/resources/{ep}/credentials:reveal")
    if wake:
        r = httpx.post(f"{CP_URL}/v1/dataplane/connect", timeout=10,
                       json={"endpoint_id": ep, "user": out["user"], "password": out["password"]})
        if r.status_code == 202:
            wait_op(c, r.json()["operation_id"])
    return out


def resources(c: Client, pid: str) -> list[dict]:
    return c.resources.list(pid)


def one(c: Client, pid: str, kind: str, name: str | None = None) -> dict:
    return next(r for r in resources(c, pid) if r["kind"] == kind and (name is None or r["name"] == name))


def load() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


def save(**kw) -> None:
    s = {**load(), **kw}
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(s, indent=2))


def need(key: str, chapter_fn) -> dict:
    s = load()
    if key not in s:
        note(f"(this chapter builds on '{chapter_fn.__name__.removeprefix('ch_')}'; running it first)")
        chapter_fn()
        s = load()
        if key not in s:
            raise SystemExit(red(f"'{chapter_fn.__name__.removeprefix('ch_')}' didn't complete; stopping"))
    return s[key]


# ---------------------------------------------------------------- chapters

def ch_intro() -> None:
    chapter(0, "The platform", "", "One regional control plane. Everything below goes through its public API.")
    h = httpx.get(f"{CP_URL}/healthz", timeout=5).json()
    ok(f"region {bold(h['region'])}, role {bold(h['role'])}, release {h['release_digest'][:12]}")
    meta = admin().meta()
    ok("engines and services joined through one adapter contract: "
       + ", ".join(sorted(a["service"] for a in meta["adapters"])))
    note(f"console  {PUBLIC_URL}/console      API docs  {PUBLIC_URL}/docs")


def ch_signup() -> None:
    chapter(1, "Sign-up to a query in seconds", "TEN-04 PRJ-01 PRJ-05 FIN-03",
            "A developer signs up with an email address (no card), creates a project from the web-app\n"
            "template, and runs SQL against real Postgres.")
    anon = Client(CP_URL, client_name="demo-tour")
    email = f"dana+{uuid.uuid4().hex[:6]}@example.com"
    t0 = time.perf_counter()
    step(f"POST /v1/signup  {email}")
    out = anon.signup(email, "Dana")
    tok, tid, ws = out["token"], out["tenant"]["id"], out["workspace"]["id"]
    dev = as_user(tok)
    wait_op(dev, out["operation"]["id"])
    ok(f"free tenant {bold(out['tenant']['slug'])} ready in {secs(t0)} — private workspace, no card")
    if out.get("verification", {}).get("sent"):
        note("a verification email went out; until it's followed, the account has restricted egress (FIN-03)")

    step("POST /v1/projects  template=web-app")
    t1 = time.perf_counter()
    r = dev.projects.create(workspace_id=ws, name="weekend-app", template="web-app")
    op = wait_op(dev, r["operation"]["id"])
    pid = r["project"]["id"]
    check(op["state"] == "succeeded", f"project ready in {secs(t1)}")
    note("operation " + op["id"] + ": " + " → ".join(s["name"] for s in op["steps"]))
    kinds = sorted({f"{x['service']}:{x['kind']}" for x in resources(dev, pid) if x["kind"] != "service"})
    note("created: " + ", ".join(kinds))

    ep = one(dev, pid, "endpoint")["id"]
    step("POST …/credentials:reveal  (an audited editor action)")
    c = creds(dev, pid, ep)
    print(f"      {dim('psql')} {bold(repr(shown_uri(c['connection_uri'])))}")
    with pg(c["connection_uri"]) as db:
        db.execute("CREATE TABLE todos (id serial PRIMARY KEY, title text NOT NULL, done boolean DEFAULT false)")
        db.execute("INSERT INTO todos (title) VALUES ('rehearse the demo'), ('book the room'), ('ship it')")
        n = db.execute("SELECT count(*) FROM todos").fetchone()[0]
        version = db.execute("SHOW server_version").fetchone()[0]
    check(n == 3, f"first SQL result {secs(t0)} after sign-up (Postgres {version}, {n} rows)")
    print(f"      {dim('console token for Dana')} {bold(shown(tok))}")
    save(dev={"token": tok, "tenant_id": tid, "workspace_id": ws, "project_id": pid, "endpoint_id": ep,
              "email": email})

    if MAILPIT:
        msg = _verification_mail(email)
        if msg:
            step("Mailpit received the verification email; following its link")
            token = msg.split("token=", 1)[1].split()[0]
            dev.request("POST", "/v1/auth/verify-email", json={"token": token})
            check(dev.get(f"/v1/tenants/{tid}")["verified"], "account verified: egress restrictions lifted")


def _verification_mail(email: str) -> str | None:
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            msgs = httpx.get(f"{MAILPIT}/api/v1/search", params={"query": f"to:{email}"}, timeout=5).json()
            if msgs.get("messages"):
                mid = msgs["messages"][0]["ID"]
                return httpx.get(f"{MAILPIT}/api/v1/message/{mid}", timeout=5).json()["Text"]
        except (httpx.HTTPError, ValueError, KeyError):
            pass
        time.sleep(0.5)
    return None


def ch_branches() -> None:
    d = need("dev", ch_signup)
    chapter(2, "Environments are branches", "PRJ-06",
            "Production is the main branch. A development environment is a copy of it with its own\n"
            "endpoint, credentials and limits; changes there never touch production.")
    dev = as_user(d["token"])
    pid = d["project_id"]
    existing = {e["name"]: e for e in dev.environments.list(pid)}
    t0 = time.perf_counter()
    if "development" not in existing:
        step("POST /v1/projects/…/environments  development, from production")
        r = dev.request("POST", f"/v1/projects/{pid}/environments",
                        json={"name": "development", "from_environment": "production"})
        wait_op(dev, r["operation"]["id"])
    env = {e["name"]: e for e in dev.environments.list(pid)}["development"]
    ok(f"development ready in {secs(t0)}: branch {env['resources'][0]['name']}, endpoint {env['endpoint'][:16]}…")
    dc = creds(dev, pid, env["endpoint_id"])
    with pg(dc["connection_uri"]) as db:
        rows = db.execute("SELECT count(*) FROM todos").fetchone()[0]
        check(rows >= 3, f"the branch starts with production's data ({rows} rows)")
        db.execute("DROP TABLE todos")
        db.execute("CREATE TABLE experiments (id int)")
    ok("on development: DROP TABLE todos; CREATE TABLE experiments")
    with pg(creds(dev, pid, d["endpoint_id"])["connection_uri"]) as db:
        n = db.execute("SELECT count(*) FROM todos").fetchone()[0]
    check(n >= 3, f"production is untouched ({n} todos)")
    check(dc["user"] != creds(dev, pid, d["endpoint_id"])["user"], "separate credentials per environment")


def ch_scale() -> None:
    d = need("dev", ch_signup)
    chapter(3, "Scale to zero, resume on connect", "SUB-03 FIN-01 FIN-02",
            "Idle compute is suspended (after the project's idle window, or on request). The next\n"
            "connection resumes it after admission against limits and budget; usage is metered.")
    dev = as_user(d["token"])
    pid, ep = d["project_id"], d["endpoint_id"]
    c = creds(dev, pid, ep, wake=False)
    step("POST …/resources/{endpoint}:suspend")
    wait_op(dev, dev.request("POST", f"/v1/projects/{pid}/resources/{ep}:suspend")["operation"]["id"])
    ok(f"endpoint is {bold(dev.resources.get(pid, ep)['state'])} — no compute running, nothing billed")
    try:
        pg(c["connection_uri"]).close()
        check(False, "a suspended endpoint refuses logins")
    except Exception as exc:  # noqa: BLE001 - psycopg.OperationalError
        ok("Postgres refuses the login: " + dim(_pg_reason(exc)))
    step("a client connects (the connection layer asks the control plane)")
    t0 = time.perf_counter()
    r = httpx.post(f"{CP_URL}/v1/dataplane/connect", timeout=10,
                   json={"endpoint_id": ep, "user": c["user"], "password": c["password"]})
    body = r.json()
    note(f"{r.status_code} {body.get('status')}: target {body.get('resume_target_s')} s")
    if body.get("operation_id"):
        wait_op(dev, body["operation_id"])
    with pg(c["connection_uri"]) as db:
        n = db.execute("SELECT count(*) FROM todos").fetchone()[0]
    check(n >= 3, f"resumed and queried in {secs(t0)} ({n} rows, same endpoint and password)")
    usage = dev.get(f"/v1/projects/{pid}/usage")
    for line in usage["lines"]:
        note(f"usage {line['service']:8} {line['unit']:18} {line['quantity']:>12.1f}  ${line['amount']:.2f}")


def ch_guardrails() -> None:
    d = need("dev", ch_signup)
    chapter(4, "Guardrails explain themselves", "CX-02 LIM-02 FIN-02 TEN-01",
            "Every refusal names its scope, the reason and the next step. Estimates come first.")
    dev = as_user(d["token"])
    pid = d["project_id"]
    br = one(dev, pid, "branch", "main")["id"]
    step("POST …/resources?dry_run=true  a 2 CU read replica")
    try:
        r = dev.request("POST", f"/v1/projects/{pid}/resources", params={"dry_run": "true"},
                        json={"service": "mercury", "kind": "endpoint", "name": "replica", "parent_id": br,
                              "spec": {"max_cu": 2, "mode": "read_only"}})
        est = r.get("estimate") or r.get("operation", {}).get("estimate") or {}
        ok(f"estimate: {est.get('units')} → ${est.get('amount', 0):.2f} ({est.get('basis', '')}); nothing started")
    except ApiError as e:
        refused(e, "admission says no, before anything is allocated")
    step("POST …/resources  max_cu=64 on the free plan")
    try:
        dev.resources.create(pid, service="mercury", kind="endpoint", name="huge", parent_id=br, spec={"max_cu": 64})
        check(False, "an over-limit size is refused")
    except ApiError as e:
        refused(e)
    step("POST /v1/projects  region=us-west-2 (outside the tenant's policy)")
    try:
        dev.projects.create(workspace_id=d["workspace_id"], name="eu-app", region="us-west-2")
        check(False, "a region outside policy is refused")
    except ApiError as e:
        refused(e)
    step("GET another tenant's project")
    other = load().get("acme", {}).get("project_id", "prj_" + "0" * 20)
    try:
        dev.projects.get(other)
        check(False, "other tenants' projects are invisible")
    except ApiError as e:
        refused(e, "indistinguishable from a missing project")


def ch_agents() -> None:
    d = need("dev", ch_signup)
    chapter(5, "Agents act with a person's delegation", "TEN-03 API-05",
            "An agent gets its own identity and grants. Through token exchange it acts for a person,\n"
            "and a call is allowed only where both may act. It reaches the platform through MCP.")
    dev = as_user(d["token"])
    pid, tid = d["project_id"], d["tenant_id"]
    step("create agent 'ops-copilot', grant it viewer on weekend-app, delegate")
    agent = dev.request("POST", f"/v1/tenants/{tid}/agents", json={"name": "ops-copilot"})
    aid = agent["principal"]["id"]
    dev.request("POST", f"/v1/projects/{pid}/grants", json={"principal_id": aid, "role": "viewer"})
    dlg = dev.request("POST", "/v1/delegations", json={"agent_id": aid})
    ok(f"delegation {dlg['id']}: person {dlg['person_id']} → agent {aid}")
    step("POST /v1/oauth/token  RFC 8693 exchange, audience cp-mcp")
    tok = httpx.post(f"{CP_URL}/v1/oauth/token", timeout=10, json={
        "subject_token": d["token"], "actor_token": agent["token"], "audience": "cp-mcp"}).json()
    ok(f"{tok['issued_token_type'].rsplit(':', 1)[-1]} for {tok['audience']}, expires in {tok['expires_in']} s")

    def mcp(method: str, params: dict | None = None) -> dict:
        return httpx.post(f"{CP_URL}/mcp", timeout=10, headers={"Authorization": f"Bearer {tok['access_token']}"},
                          json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).json()

    info = mcp("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "demo", "version": "1"}})["result"]["serverInfo"]
    tools = [t["name"] for t in mcp("tools/list")["result"]["tools"]]
    ok(f"MCP server {info['name']}: {len(tools)} tools this agent may use — {', '.join(tools)}")
    listed = mcp("tools/call", {"name": "list_projects", "arguments": {}})["result"]["structuredContent"]["items"]
    check(any(p["id"] == pid for p in listed), f"tools/call list_projects → {[p['name'] for p in listed]}")
    res = mcp("tools/call", {"name": "suspend_project", "arguments": {"project_id": pid}})
    err = res.get("result", {}).get("structuredContent", {}).get("error") or res.get("error", {})
    msg = err.get("message") if isinstance(err, dict) else str(err)
    check(bool(err), f"suspend_project refused: {yellow(str(msg))}")
    note("the person could suspend it; the agent holds only viewer, so the delegated call is denied")


def ch_pitr() -> None:
    chapter(6, "Point-in-time restore", "TEN-04 DAT-01 DAT-02",
            "An operator onboards Acme on a committed contract. Acme loads orders, someone runs a\n"
            "DELETE without a WHERE, and Acme restores to the second before — into a new branch.")
    a = admin()
    # 8 hex characters: an offboarded tenant keeps its name, so with 4 the names earlier runs left
    # behind were met again now and then ("that name is unavailable").
    slug = f"acme-{uuid.uuid4().hex[:8]}"
    step(f"operator: POST /v1/tenants  {slug}, plan committed")
    out = a.request("POST", "/v1/tenants", json={"slug": slug, "name": "Acme Corp", "home_region": "us-east-1",
                                                 "plan": "committed", "admin_email": f"cto@{slug}.example"})
    acme = as_user(out["token"])
    wait_op(acme, out["operation"]["id"])
    tid, ws = out["tenant"]["id"], out["workspace"]["id"]
    ok(f"Acme ready: plan {bold(acme.get(f'/v1/tenants/{tid}')['effective_plan'])}")
    r = acme.projects.create(workspace_id=ws, name="orders")
    wait_op(acme, r["operation"]["id"])
    pid = r["project"]["id"]
    br, ep = one(acme, pid, "branch")["id"], one(acme, pid, "endpoint")["id"]
    uri = creds(acme, pid, ep)["connection_uri"]
    with pg(uri) as db:
        db.execute("CREATE TABLE orders (id serial PRIMARY KEY, customer text, total numeric)")
        db.execute("INSERT INTO orders (customer, total) SELECT 'customer-' || g, g * 10 "
                   "FROM generate_series(1, 500) g")
    ok("500 orders loaded")
    step("nightly base backup (POST /v1/projects/…/backups)")
    b = acme.request("POST", f"/v1/projects/{pid}/backups", json={"resource_id": br})
    wait_op(acme, b["operation"]["id"])
    ok(f"backup {b['backup']['id']} (encrypted: {b['backup']['encrypted']})")
    with pg(uri) as db:
        db.execute("INSERT INTO orders (customer, total) SELECT 'late-' || g, 1 FROM generate_series(1, 25) g")
    ok("25 more orders after the backup (only in the change journal)")
    time.sleep(1)
    good = datetime.now(timezone.utc)
    time.sleep(1)
    with pg(uri) as db:
        db.execute("DELETE FROM orders")
    print(f"    {red('✗')} {bold('DELETE FROM orders;')} {dim('— oops, at')} {good.strftime('%H:%M:%S')}+1s")
    win = acme.get(f"/v1/projects/{pid}/resources/{br}/recovery-window")
    note(f"recovery window: {win['window_s'] // 86400} days, earliest {win['earliest'][11:19]}, "
         f"latest {win['latest'][11:19]}")
    step(f"POST …/resources/{{branch}}:restore-to-point  at={good.strftime('%H:%M:%S')}")
    t0 = time.perf_counter()
    r = acme.request("POST", f"/v1/projects/{pid}/resources/{br}:restore-to-point",
                     json={"at": good.isoformat(), "name": "before-delete"})
    op = wait_op(acme, r["operation"]["id"])
    nb = r["resource"]["id"]
    e = acme.resources.create(pid, service="mercury", kind="endpoint", name="recovery", parent_id=nb,
                              spec={"max_cu": 1})
    wait_op(acme, e["operation"]["id"])
    with pg(creds(acme, pid, e["resource"]["id"])["connection_uri"]) as db:
        n, total = db.execute("SELECT count(*), sum(total) FROM orders").fetchone()
    check(op["state"] == "succeeded" and n == 525,
          f"restored branch 'before-delete' has {n} orders (500 from the backup + 25 replayed) in {secs(t0)}")
    with pg(uri) as db:
        m = db.execute("SELECT count(*) FROM orders").fetchone()[0]
    ok(f"main still shows {m} rows: the restore never overwrites without confirmation")
    print(f"      {dim('console token for Acme')} {bold(shown(out['token']))}")
    save(acme={"token": out["token"], "tenant_id": tid, "project_id": pid, "branch_id": br, "endpoint_id": ep,
               "slug": slug})


def _vault(method: str, path: str, body: dict | None = None) -> httpx.Response:
    return httpx.request(method, f"{VAULT_ADDR}/v1/{path}", json=body, timeout=10,
                         headers={"X-Vault-Token": VAULT_TOKEN})


ALLOW = ('path "transit/encrypt/{k}" {{ capabilities = ["update"] }}\n'
         'path "transit/decrypt/{k}" {{ capabilities = ["update"] }}\n')
DENY = 'path "transit/*" { capabilities = ["deny"] }\n'


def _wait_key(c: Client, tid: str, want: str, timeout: float) -> tuple[dict, float]:
    t0, last = time.perf_counter(), None
    while True:
        k = c.get(f"/v1/tenants/{tid}/keys")
        if k["state"] != last:
            note(f"{time.perf_counter() - t0:5.1f} s  key {bold(k['state'])}")
            last = k["state"]
        if k["state"] == want or time.perf_counter() - t0 > timeout:
            return k, time.perf_counter() - t0
        time.sleep(1)


def ch_keys() -> None:
    a = need("acme", ch_pitr)
    chapter(7, "Customer-managed keys", "CMP-02",
            "Acme keeps its key in its own Vault. The control plane never holds it. If Acme takes access\n"
            "away, its data is cut off and sealed within the published bound; giving it back restores it.")
    acme = as_user(a["token"])
    tid, pid, ep = a["tenant_id"], a["project_id"], a["endpoint_id"]
    key = f"cp-{a['slug']}"
    step(f"Acme, in its own Vault: enable Transit, create key {key}, a policy, a token for the platform")
    _vault("POST", "sys/mounts/transit", {"type": "transit"})  # 400 if already enabled: fine
    r = _vault("POST", f"transit/keys/{key}", {})
    if r.status_code >= 400:
        raise SystemExit(f"Vault refused to create the key: {r.status_code} {r.text}")
    _vault("PUT", "sys/policies/acl/control-plane", {"policy": ALLOW.format(k=key)})
    token = _vault("POST", "auth/token/create", {"policies": ["control-plane"], "ttl": "720h",
                                                  "no_default_policy": True}).json()["auth"]["client_token"]
    ok(f"Vault token {token[:8]}… may only encrypt/decrypt with {key}")
    step("PUT /v1/tenants/{tenant}/keys")
    r = acme.request("PUT", f"/v1/tenants/{tid}/keys",
                     json={"address": VAULT_FOR_CP, "key_name": key, "token": token})
    wait_op(acme, r["operation"]["id"])
    k = acme.get(f"/v1/tenants/{tid}/keys")
    enabled = next((h for h in k["history"] if h["event"] == "enabled"), {})
    ok(f"key {bold(k['state'])}; existing backups re-encrypted under Acme's key: {enabled.get('backups_reencrypted')}")
    note(f"published: checked every {k['published']['check_interval_s']:.0f} s, "
         f"cutoff within {k['published']['cutoff_bound_s'] // 60} min of a refusal")
    uri = creds(acme, pid, ep)["connection_uri"]
    with pg(uri) as db:
        db.execute("CREATE TABLE IF NOT EXISTS invoices (id serial PRIMARY KEY, amount numeric)")
        db.execute("INSERT INTO invoices (amount) SELECT g FROM generate_series(1, 1000) g")
        before = db.execute("SELECT count(*), sum(amount) FROM invoices").fetchone()
    ok(f"Acme writes {before[0]} invoices (sum {before[1]})")

    step(f"Acme revokes the platform's access in Vault (policy → deny), at {datetime.now().strftime('%H:%M:%S')}")
    _vault("PUT", "sys/policies/acl/control-plane", {"policy": DENY})
    k, took = _wait_key(acme, tid, "sealed", timeout=k["published"]["cutoff_bound_s"])
    check(k["state"] == "sealed", f"cut off and sealed in {bold(f'{took:.0f} s')} "
                                  f"(bound {k['published']['cutoff_bound_s'] // 60} min)")
    try:
        creds(acme, pid, ep, wake=False)
        check(False, "credentials are refused while the key is unavailable")
    except ApiError as e:
        refused(e, "API")
    try:
        pg(uri).close()
        check(False, "the database refuses connections while sealed")
    except Exception as exc:  # noqa: BLE001
        ok("Postgres refuses the connection: " + dim(_pg_reason(exc)))
    note("the branch was dumped, encrypted under the data key, verified and dropped; that key is purged")

    step("Acme restores the policy")
    _vault("PUT", "sys/policies/acl/control-plane", {"policy": ALLOW.format(k=key)})
    k, took = _wait_key(acme, tid, "active", timeout=k["published"]["cutoff_bound_s"])
    check(k["state"] == "active", f"key accepted again; data restored in {bold(f'{took:.0f} s')}")
    c = creds(acme, pid, ep)  # the first connection resumes the compute that cutoff suspended
    with pg(c["connection_uri"]) as db:
        after = db.execute("SELECT count(*), sum(amount) FROM invoices").fetchone()
    check(after == before, f"every invoice is back ({after[0]}, sum {after[1]}), same endpoint and credentials")


def ch_outage_prep() -> None:
    d = need("dev", ch_signup)
    chapter(8, "The data plane outlives the control plane", "HA-03",
            "Next, the control plane's API and controller are stopped. Running databases keep serving:\n"
            "the control plane manages them but is not on the data path.")
    dev = as_user(d["token"])
    c = creds(dev, d["project_id"], d["endpoint_id"])
    save(outage={"uri": c["connection_uri"]})
    ok("connection details in hand; endpoint running")


def ch_outage_check() -> None:
    uri = load()["outage"]["uri"]
    try:
        httpx.get(f"{CP_URL}/healthz", timeout=2)
        note("(the API is still answering; stop it to see the point of this chapter)")
    except httpx.HTTPError:
        ok(f"control plane API: {red('down')} ({CP_URL} not answering)")
    t0 = time.perf_counter()
    with pg(uri) as db:
        db.execute("INSERT INTO todos (title) VALUES ('written while the control plane was down')")
        n = db.execute("SELECT count(*) FROM todos").fetchone()[0]
    check(n >= 4, f"the application keeps reading and writing ({n} todos, {secs(t0)})")


def ch_outage_after() -> None:
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            if httpx.get(f"{CP_URL}/healthz", timeout=2).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(1)
    h = httpx.get(f"{CP_URL}/healthz", timeout=5).json()
    ok(f"control plane back: role {h['role']}")
    d = load()["dev"]
    dev = as_user(d["token"])
    r = dev.request("POST", f"/v1/projects/{d['project_id']}/backups",
                    json={"resource_id": one(dev, d["project_id"], "branch", "main")["id"]})
    op = wait_op(dev, r["operation"]["id"])
    check(op["state"] == "succeeded", "management works again: a backup taken right after the restart succeeded")


# Tenants an earlier run of the tour created (see ch_signup and ch_pitr): nothing else is named so.
TOUR_TENANT = re.compile(r"^(dana-[0-9a-f]{6}-[0-9a-f]{6}|acme-(?:[0-9a-f]{4}|[0-9a-f]{8}))$")   # acme: 4 before 2026-12-06


def ch_cleanup() -> None:
    """Offboard what earlier runs of the tour left behind, so the console and the operator view show
    only this run (staging: CP_TOUR_CLEANUP). Their customer-managed keys are retired with them."""
    if os.environ.get("CP_TOUR_CLEANUP", "") in ("", "0"):
        return
    a = admin()
    old = [t for t in a.get("/v1/tenants")["items"]
           if TOUR_TENANT.match(t["slug"]) and t["state"] not in ("offboarding", "deleted")]
    for t in old:
        a.request("POST", f"/v1/tenants/{t['id']}:offboard", idempotency_key=f"tour-cleanup-{t['id']}")
    note(f"earlier tour tenants offboarded: {len(old)}")


def ch_operator() -> None:
    chapter(9, "What the operator sees", "HA-01 HA-06 HA-09 CMP-04",
            "Availability against target per function class, published degraded modes, recovery\n"
            "drills run from this release, and compliance evidence produced on request.")
    a = admin()
    av = a.get("/v1/platform/availability")
    for cls, v in av["classes"].items():
        ok(f"{cls:9} availability {v['availability'] * 100:.3f}% over {v['requests']} requests "
           f"(target {v['target'] * 100:.1f}%, error budget left {v['error_budget_remaining_minutes']:.0f} min)")
    if av.get("note"):
        note(av["note"])
    step("POST /v1/platform/drills  — each in a sandbox built from this release")
    for scenario in ("zone_loss", "region_loss", "dependency_loss", "data_plane_independence"):
        d = a.request("POST", "/v1/platform/drills", json={"scenario": scenario})
        m = d["measured"]
        detail = {
            "zone_loss": lambda: f"{m.get('workloads_in_lost_zone')} workloads recovered in {m.get('recovery_s', 0):.2f} s, "
                                 f"endpoints unchanged",
            "region_loss": lambda: f"standby promoted, Tier 0 recovered in {m.get('tier0_recovery_s', 0):.2f} s, "
                                   f"{m.get('confirmed_writes_lost')} confirmed writes lost, old writer fenced",
            "dependency_loss": lambda: f"behaviour matches what is published; {m.get('usage_events_lost')} usage events lost",
            "data_plane_independence": lambda: "new connections served and suspended projects resumed with the "
                                               "control plane down",
        }[scenario]()
        if not d["passed"]:  # say why: the drill records its own failure
            detail = f"{d.get('details', {}).get('error') or d.get('measured')}"
        check(d["passed"], f"{scenario:24} {detail}")
    rec = a.get("/v1/platform/recovery-tests")["record"]
    check(rec["launch_ready"], "every drill current: the region's recovery record says launch-ready")
    modes = a.get("/v1/platform/degraded-modes")["modes"]
    ok(f"{len(modes)} dependencies with a published degraded mode, e.g. identity: "
       f"{dim(modes['identity']['changes'])}")
    cc = a.get("/v1/platform/compliance/controls")
    ok(f"{len(cc['controls'])} controls mapped to {', '.join(cc['frameworks'])}; evidence on request")
    print()
    ch_tokens()


def ch_orchestration() -> None:
    d = need("dev", ch_signup)
    chapter(10, "Engines start in order, as one durable workflow", "ORCH-01",
            "Enabling Vector search starts Elastic Compute (EC) first, under one operation ID, and reports\n"
            "Ready only when both pass their readiness checks. If it is interrupted, the customer sees the\n"
            "pending step, and it finishes on the same EC allocation, charged once.")
    dev, a = as_user(d["token"]), admin()
    pid = d["project_id"]
    enabled = {s["service"]: s for s in dev.get(f"/v1/projects/{pid}/services")["items"]}
    if "vector" in enabled:
        note("vector is already enabled in this project (an earlier run): showing its state")
        check(enabled["vector"]["state"] == "ready", f"vector {enabled['vector']['state']}")
        return
    impair = {"dependency": "engine", "service": "vector"}
    step("operator: impair Vector's engine API (an outage in the middle of the setup)")
    a.request("POST", "/v1/platform/impairments", json={**impair, "impaired": True})
    try:
        step("POST /v1/projects/{project}/services  service=vector")
        t0 = time.perf_counter()
        op = dev.request("POST", f"/v1/projects/{pid}/services", json={"service": "vector"},
                         idempotency_key=f"tour-vector-{pid}")["operation"]
        ok(f"operation {op['id']}: " + " → ".join(s["name"] for s in op["steps"]))
        deadline = time.time() + 120
        while time.time() < deadline:
            op = dev.get(f"/v1/operations/{op['id']}")
            if op["steps"][0]["state"] == "done" and op["steps"][1]["state"] == "waiting":
                break
            time.sleep(0.5)
        svcs = {s["service"]: s for s in dev.get(f"/v1/projects/{pid}/services")["items"]}
        alloc = svcs.get("ec", {}).get("outputs", {}).get("allocation_id")
        check(op["steps"][0]["state"] == "done" and svcs["ec"]["state"] == "ready",
              f"EC ready in {secs(t0)}: allocation {alloc}, charged once")
        check(op["pending_step"] == "vector: start",
              f"the customer sees the pending step: {bold(op['pending_step'] or '-')} "
              f"({op['steps'][1].get('waiting_for', op['steps'][1]['state'])})")
        check(svcs["vector"]["state"] == "creating", "Vector not ready, so the operation isn't Ready either")
    finally:
        step("operator: the Vector engine API is back")
        a.request("POST", "/v1/platform/impairments", json={**impair, "impaired": False})
    done = wait_op(dev, op["id"], timeout=180)
    svcs = {s["service"]: s for s in dev.get(f"/v1/projects/{pid}/services")["items"]}
    check(done["state"] == "succeeded" and done["id"] == op["id"],
          f"the same operation finished: ready = {', '.join(done['result'].get('ready', []))}")
    check(svcs["vector"]["outputs"].get("ec_allocation_id") == alloc,
          f"Vector runs on the existing EC allocation {alloc}")
    charges = [ln for ln in dev.get(f"/v1/projects/{pid}/usage")["lines"] if ln["unit"] == "ec.allocation"]
    check(sum(ln["quantity"] for ln in charges) == 1, "EC allocation charged once, not again on the resume")
    ev = dev.get(f"/v1/operations/{op['id']}/events")["events"]
    note(f"timeline (GET /v1/operations/{{id}}/events): {len(ev)} events, e.g. " +
         "; ".join(f"{e['step']} {e['event']}" for e in ev if e["event"] in ("completed", "waiting"))[:160])
    note("a step that fails instead is retried under the same ID: POST /v1/operations/{id}:retry")


def ch_tokens() -> None:
    s = load()
    print(bold(f"Console: {PUBLIC_URL}/console") + dim("  (paste a token to sign in)"))
    rows = [("Dana (developer, free plan)", s.get("dev", {}).get("token")),
            ("Acme (committed plan, own key)", s.get("acme", {}).get("token")),
            ("Platform operator", ADMIN_TOKEN)]
    for who, tok in rows:
        if HIDE_OPERATOR and who == "Platform operator":
            print(f"  {who:32} {dim('CP_ADMIN_TOKEN in the control plane secret (not printed here)')}")
            continue
        print(f"  {who:32} {shown(tok) or dim('— run the tour first')}")


def print_uri(who: str) -> int:
    """The connection URI for a tenant's production database, at the address this tour reaches
    Postgres by (for `demo.sh psql`). Wakes the endpoint first if it scaled to zero."""
    s = load().get(who)
    if not s:
        print(f"no {who} state yet: run the tour first", file=sys.stderr)
        return 1
    c = creds(as_user(s["token"]), s["project_id"], s["endpoint_id"])
    uri = c["connection_uri"]
    if PG_ADDR:
        from urllib.parse import urlsplit, urlunsplit

        u = urlsplit(uri)
        uri = urlunsplit((u.scheme, f"{u.netloc.rsplit('@', 1)[0]}@{PG_ADDR}", u.path, u.query, u.fragment))
    print(uri)
    return 0


CHAPTERS = {
    "intro": ch_intro, "signup": ch_signup, "branches": ch_branches, "scale": ch_scale,
    "guardrails": ch_guardrails, "agents": ch_agents, "pitr": ch_pitr, "keys": ch_keys,
    "outage-prep": ch_outage_prep, "outage-check": ch_outage_check, "outage-after": ch_outage_after,
    "operator": ch_operator, "orchestration": ch_orchestration, "tokens": ch_tokens, "cleanup": ch_cleanup,
}
DEFAULT = ["intro", "signup", "branches", "scale", "guardrails", "agents", "pitr", "keys", "operator",
           "orchestration"]
# What the presenter is about to show, named at each pause.
TITLES = {"intro": "0. The platform", "signup": "1. Sign-up to a query in seconds",
          "branches": "2. Environments are branches", "scale": "3. Scale to zero, resume on connect",
          "guardrails": "4. Guardrails explain themselves", "agents": "5. Agents act with a person's delegation",
          "pitr": "6. Point-in-time restore", "keys": "7. Customer-managed keys",
          "outage-prep": "8. The data plane outlives the control plane", "operator": "9. What the operator sees",
          "orchestration": "10. Engines start in order, as one durable workflow"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("chapters", nargs="*", help="chapters to run (default: all but the outage steps)")
    ap.add_argument("--auto", action="store_true", help="don't pause between chapters")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--reset", action="store_true", help="forget earlier chapters' state first")
    args = ap.parse_args()
    if args.chapters[:1] == ["uri"]:  # demo.sh psql: print only the URI
        return print_uri(args.chapters[1] if len(args.chapters) > 1 else "dev")
    if args.chapters == ["tokens"]:
        ch_tokens()
        return 0
    if args.list:
        print("\n".join(CHAPTERS))
        return 0
    if args.reset and STATE.exists():
        STATE.unlink()
    todo = args.chapters or DEFAULT
    unknown = [c for c in todo if c not in CHAPTERS]
    if unknown:
        ap.error(f"unknown chapter(s): {', '.join(unknown)}; see --list")
    interactive = not args.auto and sys.stdin.isatty()
    for i, name in enumerate(todo):
        try:
            CHAPTERS[name]()
        except ApiError as e:
            print(f"    {red('✗ FAILED:')} {e}")
            FAILURES.append(f"{name}: {e}")
        if interactive and i < len(todo) - 1:
            nxt = TITLES.get(todo[i + 1])
            input(dim("\n  ⏎ next chapter" + (f": {nxt} " if nxt else " ")))
    print()
    if FAILURES:
        print(red(f"{len(FAILURES)} check(s) failed:"))
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(green("Every check passed."))
    return 0


if __name__ == "__main__":
    sys.exit(main())
