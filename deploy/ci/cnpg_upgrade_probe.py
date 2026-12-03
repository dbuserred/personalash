"""The operator upgrade rehearsal's data probe (.github/workflows/cnpg-upgrade.yml). It runs inside a
control plane API pod (kubectl exec -i ... python -c "$(cat this file)" <command>), which the
engine's NetworkPolicy admits and whose CP_MERCURY_ADMIN_URL is the engine's superuser on
engine-rw. Its database, cp_upgrade_probe, is closed to PUBLIC like a project's.

    seed    make the database and its BEFORE rows; prints {"rows": n, "checksum": "..."}
    write   insert one row every 0.2 s until killed, autocommit; prints "ack <id>" once a commit is
            acknowledged (synchronous commit: on two zones), "err <message>" when one fails (then
            it reconnects)
    check   reads {"seed": <seed's output>, "acks": [ids]} on stdin: every BEFORE row as seeded and
            every acknowledged row there; prints the longest gap between consecutive written rows
            (an upper bound on the writes' downtime); exits 1 if anything acknowledged is missing

Nothing secret is printed: the URL stays in the pod's environment.
"""
from __future__ import annotations

import json
import os
import sys
import time
from urllib.parse import urlparse

import psycopg

DB = "cp_upgrade_probe"
BEFORE = 10_000


def url(db: str) -> str:
    return urlparse(os.environ["CP_MERCURY_ADMIN_URL"])._replace(path=f"/{db}").geturl()


def seed() -> None:
    with psycopg.connect(url("postgres"), autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_catalog.pg_database WHERE datname = %s", (DB,)).fetchone():
            c.execute("CREATE DATABASE cp_upgrade_probe")
            c.execute("REVOKE CONNECT, TEMPORARY ON DATABASE cp_upgrade_probe FROM PUBLIC")
    with psycopg.connect(url(DB), autocommit=True) as c:
        c.execute("CREATE TABLE IF NOT EXISTS probe (id bigserial PRIMARY KEY, phase text NOT NULL, "
                  "at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(), payload text NOT NULL)")
        if not c.execute("SELECT 1 FROM probe WHERE phase = 'before' LIMIT 1").fetchone():
            c.execute("INSERT INTO probe (phase, payload) SELECT 'before', pg_catalog.md5(g::text) "
                      "FROM pg_catalog.generate_series(1, %s) g", (BEFORE,))
        print(json.dumps(_before(c)))


def _before(c) -> dict:
    n, digest = c.execute("SELECT count(*), pg_catalog.md5(pg_catalog.string_agg(id || ':' || payload, ',' ORDER BY id)) "
                          "FROM probe WHERE phase = 'before'").fetchone()
    return {"rows": n, "checksum": digest}


def write() -> None:
    conn = None
    while True:
        try:
            if conn is None or conn.closed:
                conn = psycopg.connect(url(DB), autocommit=True, connect_timeout=3)
            (i,), = conn.execute("INSERT INTO probe (phase, payload) VALUES ('during', 'w') RETURNING id").fetchall()
            print(f"ack {i}", flush=True)
        except psycopg.Error as e:
            print("err " + str(e).strip().splitlines()[0][:200], flush=True)
            try:
                if conn is not None:
                    conn.close()
            except psycopg.Error:
                pass
            conn = None
        time.sleep(0.2)


def check(seeded: dict, acks: list[int]) -> int:
    with psycopg.connect(url(DB)) as c:
        before = _before(c)
        have = {r[0] for r in c.execute("SELECT id FROM probe WHERE phase = 'during'").fetchall()}
        gap, = c.execute("SELECT coalesce(max(d), 0) FROM (SELECT extract(epoch FROM at - lag(at) OVER (ORDER BY at)) d "
                         "FROM probe WHERE phase = 'during') s").fetchone()
    missing = sorted(set(acks) - have)
    out = {"before": before, "before_as_seeded": before == seeded, "acknowledged": len(acks),
           "acknowledged_missing": len(missing), "missing_sample": missing[:10],
           "longest_write_gap_s": round(float(gap), 1)}
    print(json.dumps(out))
    return 0 if before == seeded and not missing and acks else 1


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "seed":
        seed()
        return 0
    if cmd == "write":
        write()
        return 0
    if cmd == "check":
        # The seed's output and the acknowledged ids come on stdin, one JSON object.
        data = json.loads(sys.stdin.read())
        return check(data["seed"], [int(i) for i in data["acks"]])
    raise SystemExit("usage: python - seed | write | check  (deploy/ci/cnpg_upgrade_probe.py)")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
