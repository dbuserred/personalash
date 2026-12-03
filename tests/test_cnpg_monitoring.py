"""The metrics queries CloudNativePG's exporter runs in every cluster (deploy/monitoring/cnpg-queries.yaml,
installed by deploy.sh as the operator's default set). Since 1.26 the chart's own default set has a
query with `target_databases: ['*']` (pg_extensions), which runs in every database the exporter can
connect to, tenants' databases included (CVE-2026-44477 was that, as the superuser). Ours runs only in
`postgres`, names only pg_catalog objects, and still produces every metric the alert rules read."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
QUERIES_FILE = ROOT / "deploy/monitoring/cnpg-queries.yaml"
QUERIES = yaml.safe_load(QUERIES_FILE.read_text())
DEPLOY = (ROOT / "deploy/aws/deploy.sh").read_text()

# SQL words followed by "(" that are syntax, not function calls a search_path could resolve.
SYNTAX = {"values", "exists", "coalesce", "greatest", "least", "extract", "case", "in", "as", "from", "join",
          "nullif", "on", "and", "or", "not", "when", "then", "else", "over", "filter", "cast", "row", "any",
          "all", "select", "where", "table", "lateral", "with", "operator"}


def _sql(name: str) -> str:
    """A query's SQL: the query itself and the predicate that decides whether it runs."""
    return QUERIES[name]["query"] + "\n" + QUERIES[name].get("predicate_query", "")


def test_no_query_runs_outside_postgres():
    assert QUERIES and all(isinstance(q, dict) and "query" in q for q in QUERIES.values())
    for name, q in QUERIES.items():
        assert "target_databases" not in q, name           # the default database only: `postgres`
        assert set(q) <= {"query", "predicate_query", "metrics", "name", "primary", "runonserver"}, (name, set(q))
    assert "pg_extensions" not in QUERIES


def test_every_relation_and_function_is_pg_catalogs():
    for name in QUERIES:
        sql = re.sub(r"'[^']*'", "''", _sql(name))   # string literals out
        # FROM that names no relation: IS [NOT] DISTINCT FROM, EXTRACT(<field> FROM ...)
        rels = re.sub(r"\bIS\s+(?:NOT\s+)?DISTINCT\s+FROM\b", " ", sql, flags=re.I)
        rels = re.sub(r"\bEXTRACT\s*\(\s*\w+\s+FROM\b", "EXTRACT(", rels, flags=re.I)
        for rel in re.findall(r"\b(?:FROM|JOIN)\s+([A-Za-z_][\w.]*)", rels, re.I):
            # a relation, or the alias list of a VALUES / sub-select (which follows a parenthesis)
            assert rel.startswith("pg_catalog.") or rel.upper() in {"TABLE", "LATERAL"}, (name, rel)
        for fn in re.findall(r"([A-Za-z_][\w.]*)\s*\(", sql):
            low = fn.lower()
            if low in SYNTAX or low.startswith("pg_catalog."):
                continue
            # an alias list: `) AS states(state)`, a column list after a sub-select's alias
            if re.search(rf"\bAS\s+{re.escape(fn)}\s*\(", sql, re.I):
                continue
            pytest.fail(f"{name}: {fn}( is not schema-qualified")
        # Operators written as OPERATOR(pg_catalog.x). A minus before a number is the literal's sign
        # (the parser folds it into the constant: no operator is looked up).
        bare = re.sub(r"OPERATOR\(pg_catalog\.[^)]+\)", "", sql)
        for op in re.findall(r"(?<![<>!=|])(=|<>|<=|>=|\|\||-(?!\s*\d)|<|>)(?![>=|])", bare):
            pytest.fail(f"{name}: a bare `{op}` (a tenant's operator could win it; write OPERATOR(pg_catalog.{op}))")


def test_backends_has_no_label_a_client_chooses():
    labels = {list(m)[0] for m in QUERIES["backends"]["metrics"] if list(m.values())[0]["usage"] == "LABEL"}
    assert labels == {"datname", "usename", "state"}
    assert "application_name" not in _sql("backends")


def test_every_metric_the_alert_rules_read_is_produced():
    produced = {f"cnpg_{spec.get('name', q)}_{list(m)[0]}" for q, spec in QUERIES.items() for m in spec["metrics"]}
    rules = "\n".join(p.read_text() for p in (ROOT / "deploy/monitoring/rules").glob("*.yaml"))
    used = set(re.findall(r"\bcnpg_[a-z0-9_]+", rules))
    query_made = {u for u in used if not u.startswith("cnpg_collector_")}  # the exporter's own: not ours
    assert query_made and query_made <= produced, query_made - produced
    runbooks = "\n".join(p.read_text() for p in (ROOT / "docs/runbooks").glob("*.md"))
    for m in set(re.findall(r"\bcnpg_pg_[a-z0-9_]+", runbooks)):
        assert m in produced, m


def test_deploy_installs_it_as_the_operators_default_set():
    body = re.search(r"^operator\(\) \{.*?^\}\n", DEPLOY, re.S | re.M).group(0)
    assert '--set-file "monitoringQueriesConfigMap.queries=$ROOT/deploy/monitoring/cnpg-queries.yaml"' in body
    # Nothing turns the defaults back on per cluster, and the only custom set any cluster names is
    # ours (cp-cnpg-queries, the same file: deploy.sh cnpg_queries).
    for p in [ROOT / "deploy/aws/deploy.sh", ROOT / "deploy/aws/k8s/restore_drill.py", *ROOT.glob("deploy/**/*.yaml")]:
        text = p.read_text()
        assert "disableDefaultQueries: false" not in text, p
        for m in re.finditer(r"customQueriesConfigMap\W+\[\{\W*name\W+([a-z0-9-]+)", text):
            assert m.group(1) == "cp-cnpg-queries", (p, m.group(1))
        if p != QUERIES_FILE:
            assert "target_databases" not in text, p


def _helm() -> str | None:
    exe = os.environ.get("HELM_BIN")
    return exe if exe and os.access(exe, os.X_OK) else shutil.which("helm")


def _cnpg_chart() -> Path | None:
    """The pinned chart, if this machine has it: CNPG_CHART_TGZ, or deploy.sh's cache. Checked against
    the pin, as deploy.sh checks it."""
    import hashlib

    version = re.search(r'^CNPG_CHART_VERSION="\$\{CNPG_CHART_VERSION:-([^}]+)\}"', DEPLOY, re.M).group(1)
    pin = re.search(r'^CNPG_CHART_SHA256="\$\{CNPG_CHART_SHA256-([0-9a-f]+)\}"', DEPLOY, re.M).group(1)
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "cp-charts"
    for p in [os.environ.get("CNPG_CHART_TGZ"), cache / f"cloudnative-pg-{version}.tgz"]:
        if p and Path(p).is_file() and hashlib.sha256(Path(p).read_bytes()).hexdigest() == pin:
            return Path(p)
    return None


def test_the_rendered_chart_carries_exactly_these_queries():
    helm, chart = _helm(), _cnpg_chart()
    if not (helm and chart):
        pytest.skip("needs helm (HELM_BIN) and the pinned CloudNativePG chart (CNPG_CHART_TGZ or deploy.sh's cache)")
    out = subprocess.run([helm, "template", "cnpg", str(chart), "--namespace", "cnpg-system",
                          "--set-file", f"monitoringQueriesConfigMap.queries={QUERIES_FILE}"],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    docs = [d for d in yaml.safe_load_all(out.stdout) if d]
    cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "cnpg-default-monitoring")
    assert yaml.safe_load(cm["data"]["queries"]) == QUERIES
    dep = next(d for d in docs if d["kind"] == "Deployment")
    env = {e["name"]: e.get("value") for e in dep["spec"]["template"]["spec"]["containers"][0].get("env", [])}
    assert env.get("MONITORING_QUERIES_CONFIGMAP") == "cnpg-default-monitoring"
    # Without our file, the chart's own set has the query that runs in every database: what this replaces.
    plain = subprocess.run([helm, "template", "cnpg", str(chart), "--namespace", "cnpg-system"],
                           capture_output=True, text=True, timeout=120)
    theirs = next(d for d in yaml.safe_load_all(plain.stdout) if d and d["kind"] == "ConfigMap"
                  and d["metadata"]["name"] == "cnpg-default-monitoring")
    assert "target_databases" in theirs["data"]["queries"]


def test_every_cluster_runs_only_our_queries():
    # An operator upgrade doesn't refresh the copy of its default queries it made in a namespace
    # earlier (the upgrade rehearsal found 1.25's still there), so every cluster switches the
    # defaults off and names ours (deploy.sh cnpg_queries) explicitly.
    import importlib.util

    src = (ROOT / "deploy/aws/deploy.sh").read_text()
    for name in ("engine", "store"):
        block = src.split(f"metadata: {{name: {name}}}", 1)[1].split("EOF", 1)[0]
        assert "disableDefaultQueries: true" in block and "name: cp-cnpg-queries, key: queries" in block, name
    assert "cnpg_queries\n  kubectl apply -n \"$NS\" -f - <<EOF" in src
    spec = importlib.util.spec_from_file_location("drill_for_queries", ROOT / "deploy/aws/k8s/restore_drill.py")
    drill = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drill)
    src_drill = (ROOT / "deploy/aws/k8s/restore_drill.py").read_text()
    assert '"disableDefaultQueries": True' in src_drill and '"name": "cp-cnpg-queries"' in src_drill
