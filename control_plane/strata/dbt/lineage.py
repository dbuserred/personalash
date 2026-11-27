"""Lineage and results from dbt's artifacts: manifest.json as a DAG (sources, seeds, snapshots,
models, exposures; tests attached to what they test), each node's compiled SQL, columns, tests and
last status from run_results.json, laid out in layers (longest path from a root) for the
dashboard to draw as SVG. Everything is capped: the graph is stored with the run.

The artifacts are the project's own output, so they are data: strings are cut, only known keys
are kept, and nothing in them is ever evaluated.
"""
from __future__ import annotations

MAX_NODES = 600
MAX_SQL = 20_000
MAX_TEXT = 1000
MAX_COLUMNS = 200
MAX_RESULTS = 3000
KINDS = ("source", "seed", "snapshot", "model", "exposure", "analysis")


def _s(v, n: int = MAX_TEXT) -> str | None:
    if v is None:
        return None
    return str(v)[:n]


def results(run_results: dict | None) -> list[dict]:
    """Per node: status, time, message, rows affected, failures."""
    out = []
    for r in ((run_results or {}).get("results") or [])[:MAX_RESULTS]:
        if not isinstance(r, dict):
            continue
        ar = r.get("adapter_response") if isinstance(r.get("adapter_response"), dict) else {}
        out.append({"unique_id": _s(r.get("unique_id"), 300), "status": _s(r.get("status"), 20),
                    "execution_time": round(float(r.get("execution_time") or 0), 3),
                    "message": _s(r.get("message"), 500), "failures": r.get("failures") if isinstance(
                        r.get("failures"), int) else None,
                    "rows_affected": ar.get("rows_affected") if isinstance(ar.get("rows_affected"), int) else None})
    return out


def build(manifest: dict | None, run_results: list[dict] | None = None) -> dict:
    """{"nodes": [...], "edges": [[from, to], ...], "truncated": bool} from manifest.json."""
    if not isinstance(manifest, dict):
        return {"nodes": [], "edges": [], "truncated": False}
    status = {r["unique_id"]: r for r in run_results or [] if r.get("unique_id")}
    raw: dict[str, dict] = {}
    for section in ("sources", "nodes", "exposures"):
        for uid, n in (manifest.get(section) or {}).items():
            if isinstance(n, dict):
                raw[str(uid)] = n
    tests: dict[str, list[dict]] = {}
    nodes: dict[str, dict] = {}
    for uid, n in raw.items():
        kind = n.get("resource_type")
        if kind == "test":
            for dep in ((n.get("depends_on") or {}).get("nodes") or []):
                r = status.get(uid) or {}
                meta = n.get("test_metadata") if isinstance(n.get("test_metadata"), dict) else {}
                tests.setdefault(dep, []).append({"name": _s(meta.get("name") or n.get("name"), 200),
                                                  "column": _s(n.get("column_name"), 200),
                                                  "status": r.get("status"), "failures": r.get("failures")})
            continue
        if kind not in KINDS:
            continue
        cfg = n.get("config") if isinstance(n.get("config"), dict) else {}
        cols = n.get("columns") if isinstance(n.get("columns"), dict) else {}
        r = status.get(uid) or {}
        nodes[uid] = {
            "id": uid[:300], "kind": kind, "name": _s(n.get("name"), 200),
            "source_name": _s(n.get("source_name"), 200) if kind == "source" else None,
            "schema": _s(n.get("schema"), 63), "relation": _s(n.get("relation_name"), 300),
            "materialized": _s(cfg.get("materialized"), 40), "language": _s(n.get("language"), 20),
            "description": _s(n.get("description")), "path": _s(n.get("original_file_path"), 300),
            "tags": [str(t)[:50] for t in (n.get("tags") or [])][:20],
            "sql": _s(n.get("compiled_code") or n.get("raw_code") or n.get("raw_sql"), MAX_SQL),
            "compiled": bool(n.get("compiled_code")),
            "columns": [{"name": _s(k, 200), "type": _s((v or {}).get("data_type"), 100),
                         "description": _s((v or {}).get("description"), 300)}
                        for k, v in list(cols.items())[:MAX_COLUMNS] if isinstance(v, dict) or v is None],
            "status": r.get("status"), "execution_time": r.get("execution_time"), "message": r.get("message"),
            "depends_on": [str(d)[:300] for d in ((n.get("depends_on") or {}).get("nodes") or [])][:200],
        }
    truncated = len(nodes) > MAX_NODES
    if truncated:
        keep = sorted(nodes, key=lambda u: (u.split(".")[0] != "model", u))[:MAX_NODES]
        nodes = {u: nodes[u] for u in keep}
    edges = []
    for uid, n in nodes.items():
        n["tests"] = tests.get(uid, [])[:50]
        for d in n.pop("depends_on"):
            if d in nodes:
                edges.append([d, uid])
    _layers(nodes, edges)
    return {"nodes": sorted(nodes.values(), key=lambda x: (x["layer"], x["row"])), "edges": edges,
            "truncated": truncated}


def _layers(nodes: dict[str, dict], edges: list[list[str]]) -> None:
    """layer = longest path from a node with no parents (cycles, which dbt refuses, are cut);
    row = position within the layer, ordered by kind and name."""
    parents: dict[str, list[str]] = {u: [] for u in nodes}
    for a, b in edges:
        parents[b].append(a)
    layer: dict[str, int] = {}

    def depth(u: str, seen: frozenset) -> int:
        if u in layer:
            return layer[u]
        ps = [p for p in parents[u] if p not in seen]
        d = 0 if not ps else 1 + max(depth(p, seen | {u}) for p in ps)
        layer[u] = d
        return d

    import sys

    old = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old, 5000))
    try:
        for u in nodes:
            depth(u, frozenset())
    finally:
        sys.setrecursionlimit(old)
    by: dict[int, list[str]] = {}
    for u, d in layer.items():
        by.setdefault(d, []).append(u)
    order = {k: i for i, k in enumerate(KINDS)}
    for d, us in by.items():
        us.sort(key=lambda u: (order.get(nodes[u]["kind"], 9), nodes[u]["name"] or ""))
        for i, u in enumerate(us):
            nodes[u]["layer"], nodes[u]["row"] = d, i


def summary(res: list[dict]) -> dict:
    out = {"success": 0, "error": 0, "fail": 0, "warn": 0, "skipped": 0, "pass": 0}
    for r in res:
        s = r.get("status")
        if s in out:
            out[s] += 1
    return out
