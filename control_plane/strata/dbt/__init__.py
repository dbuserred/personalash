"""Strata transformations: dbt (dbt-core + dbt-postgres) models built in a project's own
database, on demand or on a schedule, and dbt Cloud as an alternative.

  source.py   where the dbt project comes from (the connected repository's dbt/ folder, an
              uploaded .zip, the generated starter) and the checks before dbt sees it
  github.py   the repository's tarball through the GitHub integration's installation token
  sandbox.py  running dbt: a separate process per command (stripped environment, rlimits,
              wall-clock limit, user/network/mount/PID namespaces when available), a Unix-socket
              bridge as its only way to the database, and the `<owner>_dbt` role with a
              per-run password
  runner.py   the worker thread of one run (heartbeats, logs, results, clean-up)
  jobs.py     commands, schedules, the `strata.dbt.run` operation, the controller's pass
  lineage.py  manifest.json and run_results.json as a DAG with per-node status
  cloud.py    dbt Cloud's Administrative API v2 (documented endpoints only)
  ai.py       the assistant's dbt tools
  routes.py   /strata/v1/projects/{id}/dbt...

dbt is imported only inside the sandboxed process (the optional `dbt` extra). See docs/dbt.md and
TM-DBT-* in docs/threat-model.md.
"""
