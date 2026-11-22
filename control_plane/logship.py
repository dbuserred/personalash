"""Ship a Postgres server's database logs to the control plane (OBS-02).

Run beside each Mercury Postgres server with `log_destination = csvlog`:

    python -m control_plane ship-logs /var/lib/postgresql/16/main/log/postgresql.csv \\
        --url https://cp.example --token $CP_DATAPLANE_TOKEN [--follow]

Each line names its database; branch databases are `b_<id>`, so the control plane files each
entry under its project. Lines for other databases (the platform's own) are skipped. Messages are
redacted again on arrival.
"""
from __future__ import annotations

import csv
import io
import time
from datetime import datetime

# Postgres 13+ csvlog columns, in order.
COLUMNS = ("log_time", "user_name", "database_name", "process_id", "connection_from", "session_id",
           "session_line_num", "command_tag", "session_start_time", "virtual_transaction_id", "transaction_id",
           "error_severity", "sql_state_code", "message", "detail", "hint", "internal_query", "internal_query_pos",
           "context", "query", "query_pos", "location", "application_name", "backend_type", "leader_pid", "query_id")
LEVEL = {"DEBUG1": "debug", "DEBUG2": "debug", "DEBUG3": "debug", "DEBUG4": "debug", "DEBUG5": "debug",
         "LOG": "info", "INFO": "info", "NOTICE": "info", "WARNING": "warn", "ERROR": "error", "FATAL": "error",
         "PANIC": "error"}


def parse(text: str) -> list[dict]:
    """csvlog lines to ingestion entries. Lines that span several physical lines are handled by csv."""
    out = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 14:
            continue
        rec = dict(zip(COLUMNS, row))
        db = rec.get("database_name") or ""
        if not db.startswith("b_"):
            continue
        msg = rec["message"]
        if rec.get("detail"):
            msg += f" ({rec['detail']})"
        at = datetime.strptime(rec["log_time"].rsplit(" ", 1)[0], "%Y-%m-%d %H:%M:%S.%f")
        tz = rec["log_time"].rsplit(" ", 1)[1]
        out.append({"database": db, "service": "mercury", "level": LEVEL.get(rec["error_severity"], "info"),
                    "message": msg, "at": at.isoformat() + ("+00:00" if tz in ("UTC", "GMT") else ""),
                    "attrs": {"user": rec.get("user_name"), "sqlstate": rec.get("sql_state_code"),
                              "command": rec.get("command_tag"), "session_id": rec.get("session_id"),
                              "query": rec.get("query") or None, "backend_type": rec.get("backend_type")}})
    return out


def ship(path: str, url: str, token: str, follow: bool = False, batch: int = 500) -> int:
    import httpx

    sent = 0
    with open(path, encoding="utf-8", errors="replace") as f, httpx.Client(timeout=10) as c:
        buf = ""
        while True:
            chunk = f.read()
            if chunk:
                buf += chunk
                complete, _, buf = buf.rpartition("\n")
                entries = parse(complete + "\n") if complete else []
                for i in range(0, len(entries), batch):
                    r = c.post(url.rstrip("/") + "/v1/dataplane/logs", json={"entries": entries[i:i + batch]},
                               headers={"Authorization": f"Bearer {token}"})
                    r.raise_for_status()
                    sent += r.json()["accepted"]
            elif not follow:
                return sent
            else:
                time.sleep(1)
