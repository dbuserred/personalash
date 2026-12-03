"""The read pooler, checked in the cluster (deploy.sh pg-read-check; CI's kind rehearsal runs it, and
staging after turning the read pooler on). docs/strata.md, "Read-only connections"; README, "Read
pooler".

    python3 pg_read_check.py <namespace>

What it proves, with kubectl only (no tenant, no API):

  1. engine-pooler-read is a Pooler of type ro, transaction mode, and otherwise the transaction
     pooler's twin: the same auth_query and secret, parameters (TLS required), instances;
  2. the controller writes the same pg_hba into it as into the other two (it waits for that);
  3. its pods are ready, and the engine's -ro Service (where it sends its server connections) has
     endpoints, none of them the primary;
  4. end to end, with a throwaway login (a member of cp_pooler_login, as a project's login is) and
     its own database: a rule for one engine pod's address is added to the read pooler's pg_hba
     the way the controller writes a project's rule (kind's pod addresses are private, which no
     project's allow-list may hold), and then, through the read pooler, from that pod:
       - the login reads from a replica (pg_is_in_recovery() is true),
       - a write is refused ("read-only transaction"),
       - another database is refused, plaintext is refused, the superuser is refused;
     and from another pod (an address on no list): refused.
     Then the rule, the login and both databases are removed again.

The login's password is random, set as a SCRAM verifier computed here, and reaches psql on its
standard input only (never a command line, never printed).
"""
from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import json
import re
import secrets
import subprocess
import sys
from pathlib import Path
import time

POOLER, TX = "engine-pooler-read", "engine-pooler-tx"
def lookup_sql() -> str:
    """The pooler's auth_query function (control_plane/strata/pipelines/endpoint.py LOOKUP_SQL), read
    from the source rather than copied. CloudNativePG 1.28+ runs the auth_query in `postgres`
    (auth_dbname), where the controller installs it; an older operator ran it in the database the
    client asks for, so the throwaway database gets it too, as a project's does (endpoint.ensure_lookup)."""
    src = (Path(__file__).resolve().parents[2] / "control_plane/strata/pipelines/endpoint.py").read_text()
    for node in ast.parse(src).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "LOOKUP_SQL" for t in node.targets):
            return ast.literal_eval(node.value)
    raise SystemExit("LOOKUP_SQL not found in endpoint.py")


LOGIN = DB = "zz_read_check"
OTHER_DB = "zz_read_check_other"
HEAD = 2  # the two hostnossl rejects the controller always writes first


def scram_verifier(password: str, iterations: int = 4096) -> str:
    salt = secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b = lambda x: base64.b64encode(x).decode()  # noqa: E731
    return f"SCRAM-SHA-256${iterations}:{b(salt)}${b(hashlib.sha256(client_key).digest())}:{b(server_key)}"


def with_rule(hba: list[str], rule: str) -> list[str]:
    """The pooler's rules with one more allow rule where the controller puts projects' rules."""
    out = [r for r in hba if r != rule]
    return out[:HEAD] + [rule] + out[HEAD:]


def same_as_tx(read: dict, tx: dict) -> list[str]:
    """What differs between the read pooler's spec and the transaction pooler's, but for the type
    (and pg_hba, which the controller writes into both)."""
    problems = []
    rs, ts = read.get("spec") or {}, tx.get("spec") or {}
    if rs.get("type") != "ro":
        problems.append(f"type is {rs.get('type')!r}, not 'ro'")
    if (rs.get("pgbouncer") or {}).get("poolMode") != "transaction":
        problems.append("not transaction mode")
    for key in ("cluster", "instances", "template", "serviceTemplate"):
        if rs.get(key) != ts.get(key):
            problems.append(f"{key} differs from {TX}'s")
    for key in ("authQuery", "authQuerySecret", "parameters"):
        if (rs.get("pgbouncer") or {}).get(key) != (ts.get("pgbouncer") or {}).get(key):
            problems.append(f"pgbouncer.{key} differs from {TX}'s")
    hba = (rs.get("pgbouncer") or {}).get("pg_hba") or []
    if not {"hostnossl all all 0.0.0.0/0 reject", "hostnossl all all ::/0 reject"} <= set(hba[:2]):
        problems.append("TLS isn't required of clients (pg_hba doesn't start by rejecting hostnossl)")
    return problems


class Kube:
    def __init__(self, ns: str):
        self.ns = ns

    def run(self, *args, stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(["kubectl", "-n", self.ns, *args], input=stdin, capture_output=True, text=True,
                              check=check, timeout=120)

    def json(self, *args) -> dict:
        return json.loads(self.run("get", *args, "-o", "json").stdout)

    def sql(self, pod: str, statements: str) -> None:
        """As the superuser on the primary, through the local socket; statements on stdin."""
        self.run("exec", "-i", pod, "-c", "postgres", "--", "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1",
                 stdin="SET log_statement = 'none';\n" + statements)

    def try_login(self, pod: str, conninfo: str, query: str, password: str) -> subprocess.CompletedProcess:
        """psql from `pod` through the read pooler; the password on stdin into PGPASSWORD."""
        script = 'IFS= read -r PGPASSWORD; export PGPASSWORD; exec psql "$0" -X -A -t -v ON_ERROR_STOP=1 -c "$1"'
        return self.run("exec", "-i", pod, "-c", "postgres", "--", "sh", "-c", script, conninfo, query,
                        stdin=password + "\n", check=False)


def main(ns: str) -> int:
    k = Kube(ns)
    ok = lambda s: print(f"ok: {s}", flush=True)  # noqa: E731

    def fail(s: str) -> int:
        print(f"FAILED: {s}", flush=True)
        return 1

    read, tx = k.json("pooler", POOLER), k.json("pooler", TX)
    problems = same_as_tx(read, tx)
    if problems:
        return fail("; ".join(problems))
    ok(f"{POOLER} is type ro, transaction mode, and otherwise {TX}'s twin (auth_query, secret, TLS, instances)")
    for _ in range(80):  # the controller writes every Pooler at its first pass, and every 5 minutes
        read, tx = k.json("pooler", POOLER), k.json("pooler", TX)
        if read["spec"]["pgbouncer"].get("pg_hba") == tx["spec"]["pgbouncer"].get("pg_hba"):
            break
        time.sleep(5)
    else:
        return fail(f"the controller hasn't written {TX}'s pg_hba into {POOLER}")
    ok("the controller writes the same pg_hba into it")
    k.run("rollout", "status", f"deploy/{POOLER}", "--timeout=5m")
    cluster = k.json("cluster", "engine")
    primary = cluster["status"]["currentPrimary"]
    pods = {p["metadata"]["name"]: p["status"].get("podIP") for p in k.json("pods", "-l", "cnpg.io/cluster=engine")["items"]
            if re.fullmatch(r"engine-\d+", p["metadata"]["name"]) and p["status"].get("podIP")}
    ro = [a.get("ip") for s in (k.json("endpoints", "engine-ro").get("subsets") or []) for a in s.get("addresses") or []]
    if not ro or pods.get(primary) in ro:
        return fail(f"engine-ro's endpoints {ro} (the primary is {pods.get(primary)})")
    ok(f"its pods are ready; engine-ro has {len(ro)} replica(s), not the primary")
    others = [p for p in pods if p != primary]
    if not others:
        return fail("no second engine pod to try a non-allow-listed address from")
    allowed_pod, other_pod = primary, others[0]
    rule = f"hostssl {DB} {LOGIN} {pods[allowed_pod]}/32 scram-sha-256"
    password = secrets.token_urlsafe(24)
    k.sql(primary, f"""
DROP DATABASE IF EXISTS {DB} WITH (FORCE);
DROP DATABASE IF EXISTS {OTHER_DB} WITH (FORCE);
DROP ROLE IF EXISTS {LOGIN};
CREATE ROLE {LOGIN} LOGIN NOSUPERUSER NOINHERIT NOREPLICATION CONNECTION LIMIT 5 PASSWORD '{scram_verifier(password)}';
GRANT cp_pooler_login TO {LOGIN};
CREATE DATABASE {DB} OWNER {LOGIN};
REVOKE CONNECT, TEMPORARY ON DATABASE {DB} FROM PUBLIC;
GRANT CONNECT ON DATABASE {DB} TO {LOGIN};
GRANT CONNECT ON DATABASE {DB} TO cp_pooler_auth;
CREATE DATABASE {OTHER_DB};
REVOKE CONNECT, TEMPORARY ON DATABASE {OTHER_DB} FROM PUBLIC;
\\connect {DB}
{lookup_sql()}
GRANT USAGE ON SCHEMA _cp_pooler TO cp_pooler_auth;
GRANT EXECUTE ON FUNCTION _cp_pooler.lookup(text) TO cp_pooler_auth;
""")
    base = f"host={POOLER} port=5432 user={LOGIN} sslmode=require connect_timeout=10"

    def allowed(query: str) -> subprocess.CompletedProcess:
        """From the allow-listed pod, with the rule in place: the controller rewrites the rules now
        and then (every 5 minutes), so it is put back, and PgBouncer given time to reload, as needed."""
        got = None
        for _ in range(30):
            hba = k.json("pooler", POOLER)["spec"]["pgbouncer"]["pg_hba"]
            if rule not in hba:
                k.run("patch", "pooler", POOLER, "--type", "merge", "-p",
                      json.dumps({"spec": {"pgbouncer": {"pg_hba": with_rule(hba, rule)}}}))
            got = k.try_login(allowed_pod, f"{base} dbname={DB}", query, password)
            if "login rejected" not in got.stderr and "no pg_hba" not in got.stderr \
                    and "timeout" not in got.stderr:
                return got
            time.sleep(4)
        return got

    try:
        got = allowed("select pg_catalog.pg_is_in_recovery()")
        if got.returncode != 0 or got.stdout.strip() != "t":
            return fail(f"the allow-listed login through {POOLER}: {got.stderr.strip()[-300:]}")
        ok("an allow-listed login reads through it, from a replica (pg_is_in_recovery() = t)")
        w = allowed("create table zz_write (x int)")
        if w.returncode == 0 or "read-only transaction" not in w.stderr:
            return fail(f"a write through {POOLER} wasn't refused as read-only: {w.stderr.strip()[-300:]}")
        ok("a write is refused (cannot execute CREATE TABLE in a read-only transaction)")
        for what, pod, conninfo in (
                ("another database", allowed_pod, f"{base} dbname={OTHER_DB}"),
                ("plaintext", allowed_pod, f"{base.replace('sslmode=require', 'sslmode=disable')} dbname={DB}"),
                ("the superuser", allowed_pod, f"{base.replace(f'user={LOGIN}', 'user=postgres')} dbname=postgres"),
                ("an address on no allow-list", other_pod, f"{base} dbname={DB}")):
            r = k.try_login(pod, conninfo, "select 1", password)
            if r.returncode == 0 or "FATAL" not in r.stderr:
                return fail(f"{what} through {POOLER} wasn't refused by the pooler: {r.stderr.strip()[-300:]}")
            ok(f"{what}: refused ({r.stderr.strip().splitlines()[-1][-120:]})")
        return 0
    finally:
        hba = k.json("pooler", POOLER)["spec"]["pgbouncer"]["pg_hba"]
        if rule in hba:
            k.run("patch", "pooler", POOLER, "--type", "merge", "-p",
                  json.dumps({"spec": {"pgbouncer": {"pg_hba": [r for r in hba if r != rule]}}}), check=False)
        k.sql(primary, f"DROP DATABASE IF EXISTS {DB} WITH (FORCE);\nDROP DATABASE IF EXISTS {OTHER_DB} WITH (FORCE);\n"
                       f"DROP ROLE IF EXISTS {LOGIN};\n")
        print("cleaned up: the rule, the login and its databases", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: pg_read_check.py <namespace>")
    sys.exit(main(sys.argv[1]))
