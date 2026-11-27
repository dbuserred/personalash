"""The assistant's dbt tools. Reading (jobs, the last run, a model's lineage) runs at once;
starting a run is a change to the database, so it pauses for the person's approval like a
migration does (strata/assistant.py's APPROVAL_TOOLS)."""
from __future__ import annotations

from sqlalchemy import select

from ... import errors
from ...models import StrataDbtJob, StrataDbtRun

READ = [
    ("dbt_list_jobs", "List the project's dbt jobs (Transformations): name, commands, schedule, last status.", {}, []),
    ("dbt_last_run", "The latest dbt run (or a job's latest run): status, summary, and the models and tests that "
                     "failed, with their messages.",
     {"job": {"type": "string", "description": "A job's name (optional)."}}, []),
    ("dbt_model_lineage", "A dbt model's (or source's) lineage from the latest run: what it reads from and what "
                          "reads it, its columns, tests and last status, and its compiled SQL. Without a model, "
                          "the list of models.",
     {"model": {"type": "string", "description": "The model's name, e.g. stg_orders (optional)."}}, []),
]
WRITE = [
    ("dbt_trigger_run", "Start a dbt run: a job by name, or a command like `dbt build --select orders`. It changes "
                        "tables in the dbt target schema.",
     {"job": {"type": "string", "description": "A job's name."},
      "command": {"type": "string", "description": "One dbt command, e.g. dbt build --select tag:daily."}}, []),
]
NAMES = frozenset(t[0] for t in READ + WRITE)


def _latest(db, proj, job=None) -> StrataDbtRun | None:
    q = select(StrataDbtRun).where(StrataDbtRun.project_id == proj.id)
    if job is not None:
        q = q.where(StrataDbtRun.job_id == job.id)
    return db.scalars(q.order_by(StrataDbtRun.created_at.desc()).limit(1)).first()


def call(request, db, ctx, proj, name: str, args: dict) -> dict:
    from .routes import _job, job_view, run_view, start_run

    if name == "dbt_list_jobs":
        return {"jobs": [job_view(j) for j in db.scalars(select(StrataDbtJob).where(StrataDbtJob.project_id == proj.id)
                                                          .order_by(StrataDbtJob.name))]}
    if name == "dbt_last_run":
        job = _job(db, proj, str(args["job"])) if args.get("job") else None
        r = _latest(db, proj, job)
        if r is None:
            return {"run": None, "note": "no dbt run yet"}
        bad = [x for x in r.results or [] if x.get("status") in ("error", "fail", "warn")][:30]
        return {"run": run_view(r), "problems": bad}
    if name == "dbt_model_lineage":
        r = next((x for x in db.scalars(select(StrataDbtRun).where(StrataDbtRun.project_id == proj.id)
                                        .order_by(StrataDbtRun.created_at.desc()).limit(50))
                  if (x.lineage or {}).get("nodes")), None)
        if r is None:
            return {"note": "no lineage yet: run the dbt project once"}
        nodes = {n["id"]: n for n in r.lineage["nodes"]}
        want = str(args.get("model") or "").strip()
        if not want:
            return {"run_id": r.id, "nodes": [{"name": n["name"], "kind": n["kind"], "schema": n.get("schema"),
                                               "status": n.get("status")} for n in nodes.values()][:300]}
        hit = next((n for n in nodes.values() if n["name"] == want or n["id"] == want), None)
        if hit is None:
            raise errors.NotFound(f"no model or source named {want[:80]!r} in the latest lineage")
        ups = [nodes[a]["name"] for a, b in r.lineage["edges"] if b == hit["id"] and a in nodes]
        downs = [nodes[b]["name"] for a, b in r.lineage["edges"] if a == hit["id"] and b in nodes]
        return {"run_id": r.id, "node": {k: hit.get(k) for k in ("id", "kind", "name", "schema", "relation",
                                                                 "materialized", "description", "columns", "tests",
                                                                 "status", "message", "execution_time", "sql")},
                "reads_from": ups, "read_by": downs}
    if name == "dbt_trigger_run":
        cmd = str(args.get("command") or "").strip()
        run = start_run(request, db, ctx, proj, job_ref=str(args["job"]) if args.get("job") else None,
                        commands=[cmd] if cmd else None, trigger="assistant")
        return {"run": run_view(run), "note": "Queued. Follow it on the Transformations page."}
    raise errors.NotFound(f"unknown tool {name}")


def proposal(args: dict) -> dict:
    what = f"job {args['job']}" if args.get("job") else (args.get("command") or "dbt build")
    return {"title": f"Run dbt: {str(what)[:120]}", "detail": str(args.get("command") or f"dbt job {args.get('job')}"),
            "language": "text"}
