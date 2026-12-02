"""Ship a Postgres server's database logs to the control plane (OBS-02).

Run beside each Mercury Postgres server with `log_destination = csvlog`:

    python -m control_plane ship-logs /var/lib/postgresql/16/main/log/postgresql.csv \\
        --url https://cp.example --token $CP_DATAPLANE_TOKEN [--follow]

Each line names its database; branch databases are `b_<id>`, so the control plane files each
entry under its project. Lines for other databases (the platform's own) are skipped. Messages are
redacted again on arrival.

Times: csvlog writes each line's time in the server's `log_timezone`, followed by that zone's
abbreviation (`UTC`, `CET`, `CEST`, `EST`) or, for zones without one, a numeric offset (`+03`,
`-0330`). Entries are sent in UTC. Numeric offsets and the unambiguous abbreviations in
`ZONE_OFFSETS` are converted; anything else (an abbreviation like `CST` or `IST` that means
different offsets in different places) is refused with an error rather than guessed. Set
`log_timezone = 'UTC'` on the server (recommended) to avoid the question entirely.
"""
from __future__ import annotations

import csv
import io
import re
import time
from datetime import datetime, timedelta, timezone

# Zone abbreviations Postgres prints (from the tz database) that mean one offset only, in hours
# east of UTC. Ambiguous ones, such as CST (US Central or China) and IST (India, Ireland or
# Israel), are deliberately left out.
ZONE_OFFSETS = {
    "UTC": 0, "GMT": 0, "UT": 0, "Z": 0, "WET": 0, "WEST": 1, "BST": 1, "CET": 1, "CEST": 2, "MET": 1,
    "MEST": 2, "EET": 2, "EEST": 3, "MSK": 3, "SAST": 2, "HKT": 8, "AWST": 8, "JST": 9, "KST": 9,
    "ACST": 9.5, "ACDT": 10.5, "AEST": 10, "AEDT": 11, "NZST": 12, "NZDT": 13, "HST": -10, "AKST": -9,
    "AKDT": -8, "PST": -8, "PDT": -7, "MST": -7, "MDT": -6, "CDT": -5, "EST": -5, "EDT": -4, "AST": -4,
    "ADT": -3, "NST": -3.5, "NDT": -2.5,
}
_NUMERIC = re.compile(r"^([+-])(\d{2}):?(\d{2})?(?::?(\d{2}))?$")


class UnknownLogTimezone(ValueError):
    """A csvlog time in a zone this shipper can't place unambiguously."""


def _offset(zone: str) -> timedelta:
    if zone in ZONE_OFFSETS:
        return timedelta(hours=ZONE_OFFSETS[zone])
    m = _NUMERIC.match(zone)
    if m:
        sign = -1 if m.group(1) == "-" else 1
        return sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3) or 0), seconds=int(m.group(4) or 0))
    raise UnknownLogTimezone(
        f"can't tell which UTC offset the log time zone {zone!r} means; set log_timezone = 'UTC' in the "
        "server's postgresql.conf (and reload) so database logs are filed at the right time")


def log_time(value: str) -> datetime:
    """A csvlog `log_time` ("2026-11-22 10:00:01.123 CET") as an aware UTC datetime."""
    stamp, _, zone = value.rpartition(" ")
    at = datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S.%f")
    return (at - _offset(zone)).replace(tzinfo=timezone.utc)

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
        out.append({"database": db, "service": "mercury", "level": LEVEL.get(rec["error_severity"], "info"),
                    "message": msg, "at": log_time(rec["log_time"]).isoformat(),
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
