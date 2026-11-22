"""HA-02 acceptance from the probe's result: during an upgrade and a simulated zone loss, critical
APIs keep succeeding within their latency targets and no accepted operation is lost."""
import json
import os
import sys

READ_TARGET_MS, CHANGE_TARGET_MS = 750.0, 500.0

line = next(x for x in open(sys.argv[1]) if x.startswith("PROBE-RESULT "))
r = json.loads(line[len("PROBE-RESULT "):])
checks = {
    "requests answered (no failures)": (len(r["failures"]) == 0, f"{len(r['failures'])} failed"),
    "no accepted operation lost": (not r["lost_operations"], f"{len(r['lost_operations'])} lost of {r['operations']}"),
    "read p99 within 750 ms": ((r["p99_ms"]["read"] or 1e9) <= READ_TARGET_MS, f"{r['p99_ms']['read']} ms"),
    "change p99 within 500 ms": ((r["p99_ms"]["change"] or 1e9) <= CHANGE_TARGET_MS, f"{r['p99_ms']['change']} ms"),
}
lines = ["## HA-02: rolling upgrade and zone loss under load", "",
         f"{r['requests']['read']} reads and {r['requests']['change']} changes over {r['duration_s']:.0f} s; "
         f"{r['retried']} needed a retry; {r['operations']} operations started.", "",
         "| Check | Result | |", "|---|---|---|",
         *[f"| {k} | {v} | {'✅' if ok else '❌'} |" for k, (ok, v) in checks.items()], ""]
if r["failures"]:
    lines += ["Failures:", "```", json.dumps(r["failures"][:20], indent=1), "```"]
if r["lost_operations"]:
    lines += ["Lost operations:", "```", json.dumps(r["lost_operations"][:20], indent=1), "```"]
text = "\n".join(lines)
print(text)
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(text + "\n")
sys.exit(0 if all(ok for ok, _ in checks.values()) else 1)
