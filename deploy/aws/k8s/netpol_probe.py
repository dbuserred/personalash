"""In-pod probes for `deploy.sh netpol-check` (deploy/aws/README.md, "Turning on NetworkPolicy
enforcement"). deploy.sh pipes this file into `python -` in a pod (an API pod, a sandbox worker, the
cache's TLS proxy, a throwaway probe pod): standard library only, nothing installed, nothing written.

    python - resolve <name>=<host:port|env:VAR>... -> name=address:port words (those that resolve here)
    python - probe <name>=<target>:<allow|deny>...  -> NETPOL-PROBE {json}; exit 1 if any is wrong
    python - prometheus <url> <job>:<min>...      -> NETPOL-PROM {json}; exit 1 if a target is down
    python - imds [<host:port>]                   -> IMDS-PROBE {json} (deploy.sh efs-imds-check)

A probe target is `<host>:<port>` (a name is resolved in the pod), `env:<VAR>` (a connection URL in
the pod's own environment, e.g. CP_DATABASE_URL: its host and port are used, and neither is printed,
so no credential or address leaves the pod) or `dns:<name>` (the name resolves, nothing more). A TCP
connection that completes is "reached"; refused, timed out or unroutable is not. "allow" must be
reached, "deny" must not. What a probe can't tell: a refusal by a NetworkPolicy from one by
something else (a security group, a stopped server); the positive controls next to each deny say
the pod's network works at all.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

DEFAULT_PORTS = {"postgresql": 5432, "postgres": 5432, "postgresql+psycopg": 5432, "redis": 6379,
                 "rediss": 6379, "http": 80, "https": 443}


def parse(spec: str) -> tuple[str, str, str]:
    """name=target:want -> (name, target, want)."""
    name, _, rest = spec.partition("=")
    target, _, want = rest.rpartition(":")
    if not name or not target or want not in ("allow", "deny"):
        raise SystemExit(f"bad probe {spec!r}: name=<host:port|env:VAR|dns:name>:<allow|deny>")
    return name, target, want


def address(target: str) -> tuple[str, int] | None:
    """(host, port) to connect to; None when an env: target isn't set in this pod."""
    if target.startswith("env:"):
        url = os.environ.get(target[4:], "")
        if not url:
            return None
        u = urllib.parse.urlsplit(url)
        return (u.hostname or "", u.port or DEFAULT_PORTS.get(u.scheme, 0))
    host, _, port = target.rpartition(":")
    return (host.strip("[]"), int(port))


def reaches(target: str, timeout: float) -> bool | None:
    if target.startswith("dns:"):
        try:
            socket.getaddrinfo(target[4:], None)
            return True
        except OSError:
            return False
    addr = address(target)
    if addr is None:
        return None
    try:
        with socket.create_connection(addr, timeout=timeout):
            return True
    except (OSError, ValueError):
        return False


def probe(specs: list[str], timeout: float = 4.0) -> dict:
    parsed = [parse(s) for s in specs]
    with ThreadPoolExecutor(max_workers=max(1, len(parsed))) as pool:
        seen = list(pool.map(lambda p: reaches(p[1], timeout), parsed))
    results = []
    for (name, target, want), reached in zip(parsed, seen):
        # The target as given: for env: only the variable's name, never its value.
        if reached is None:
            results.append({"name": name, "target": target, "want": want, "reached": None, "ok": True,
                            "note": "not set in this pod: skipped"})
            continue
        results.append({"name": name, "target": target, "want": want, "reached": reached,
                        "ok": reached == (want == "allow")})
    return {"results": results, "passed": all(r["ok"] for r in results)}


def resolve(items: list[str]) -> list[str]:
    """For pods without DNS (the analytics workers) or without the variable: the address, worked out
    here. An address is printed, never the URL it came from."""
    out = []
    for item in items:
        name, _, target = item.partition("=")
        try:
            addr = address(target)
            if addr and addr[0] and addr[1]:
                out.append(f"{name}={socket.gethostbyname(addr[0])}:{addr[1]}")
        except (OSError, ValueError):
            pass
    return out


def prometheus(url: str, wants: list[str], wait_s: float = 150.0) -> dict:
    """Every active target of the named jobs is up, and each has at least <min> up targets. Waits up
    to wait_s (a scrape every 30 s, and a target goes up only after one)."""
    need = {}
    for w in wants:
        job, _, n = w.partition(":")
        need[job] = int(n or 1)
    deadline = time.time() + wait_s
    while True:
        data = json.load(urllib.request.urlopen(url.rstrip("/") + "/api/v1/targets?state=active", timeout=10))
        up, down = {}, []
        for t in data["data"]["activeTargets"]:
            job = t["labels"].get("job", "")
            if job not in need:
                continue
            if t["health"] == "up":
                up[job] = up.get(job, 0) + 1
            else:
                down.append({"job": job, "instance": t["labels"].get("instance", ""),
                             "health": t["health"], "error": (t.get("lastError") or "")[:200]})
        short = {j: n for j, n in need.items() if up.get(j, 0) < n}
        if (not down and not short) or time.time() > deadline:
            return {"up": up, "down": down, "missing": short, "passed": not down and not short}
        time.sleep(10)


IMDS = "169.254.169.254:80"


def imds(target: str = IMDS, timeout: float = 4.0) -> dict:
    """Does the node's metadata service answer this pod? An IMDSv2 token request (PUT
    /latest/api/token), as every AWS SDK makes first. With the nodes' hop limit at 1 the TCP
    connection may still open, but the answer never comes back to a pod off the host network
    ("no-answer"); "no-connection" is a NetworkPolicy (or the hop limit); "reachable" means a pod can
    fetch the node role's credentials. The token is read and dropped here: never printed, never
    used. No proxy: the request goes to the address itself."""
    host, _, port = target.rpartition(":")
    out: dict = {"target": target}
    try:
        socket.create_connection((host, int(port)), timeout=timeout).close()
    except OSError as exc:
        out.update(state="no-connection", error=type(exc).__name__)
        return out
    req = urllib.request.Request(f"http://{target}/latest/api/token", method="PUT", data=b"",
                                 headers={"X-aws-ec2-metadata-token-ttl-seconds": "30"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as r:
            r.read()
            out.update(state="reachable", http=r.status)
    except urllib.error.HTTPError as exc:  # it answered, if only to refuse: a pod reaches it
        out.update(state="reachable", http=exc.code)
    except (OSError, ValueError) as exc:  # timed out, or the connection dropped without an answer
        out.update(state="no-answer", error=type(exc).__name__)
    return out


def main(argv: list[str]) -> int:
    if argv[:1] == ["resolve"]:
        print(" ".join(resolve(argv[1:])), flush=True)
        return 0
    if argv[:1] == ["probe"]:
        out = probe(argv[1:])
        print("NETPOL-PROBE " + json.dumps(out, sort_keys=True), flush=True)
        return 0 if out["passed"] else 1
    if argv[:1] == ["prometheus"] and len(argv) >= 3:
        out = prometheus(argv[1], argv[2:])
        print("NETPOL-PROM " + json.dumps(out, sort_keys=True), flush=True)
        return 0 if out["passed"] else 1
    if argv[:1] == ["imds"] and len(argv) <= 2:
        print("IMDS-PROBE " + json.dumps(imds(*argv[1:]), sort_keys=True), flush=True)
        return 0
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
