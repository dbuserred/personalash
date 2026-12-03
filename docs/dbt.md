# Transformations (dbt): design notes and confirmed facts

How Strata runs dbt for a project, why it is built this way, and what was checked against dbt's
own sources. The user guide is "Transformations (dbt)" in docs/strata.md; the threat-model rows
are TM-DBT-1 to TM-DBT-9 in docs/threat-model.md. The code is in `control_plane/strata/dbt/`.

## Versions

| Package | Version | Released | Why this one |
|---|---|---|---|
| dbt-core | 1.12.7 | 2026-11-12 | latest 1.12 patch, more than two weeks old |
| dbt-postgres | 1.11.0 | 2026-07-16 | latest |
| dbt-adapters | 1.24.5 | 2026-07-15 | 1.24.6 (2026-11-17) is less than two weeks old; dbt-core 1.12.7 needs >= 1.24.5 |

They are the optional `dbt` extra (`pip install '.[dbt]'`) and are in the Docker image. pip-audit
on a clean environment with exactly these reports no known vulnerabilities (2026-11-27). The
control plane never imports dbt: only the sandboxed process does.

## How a run works

1. **Source.** The connected GitHub repository's tarball at the production branch's head (or a
   pull request's head), fetched with the GitHub integration's installation token (scoped to the
   repository, `contents: read`); only `<directory>/` (default `dbt/`) is unpacked. Or a stored
   `.zip` (an upload, or the generated starter project), 5 MB at most.
2. **Unpacking** refuses absolute paths, `..`, backslashes, control characters, links, devices
   and FIFOs; caps files (2,000), file size (2 MB), bytes unpacked (40 MB), bytes decompressed
   (200 MB, skipped members included), zip compression ratio (200:1); never trusts declared
   sizes; creates every directory itself and opens files with `O_EXCL | O_NOFOLLOW`.
3. **Checks.** `dbt_project.yml` paths must stay in the project; `.py` files are refused (Python
   models need a warehouse that runs Python; dbt-postgres builds SQL models only, and the manifest
   is checked again for `language: python` after parsing); the repository's `profiles.yml` is
   deleted. Packages: `local:` packages are installed offline (`dbt deps` with no network);
   hub/git/tarball packages must be **vendored** (committed under `dbt_packages/`), otherwise the
   run is refused with a message saying how. Strata does not download packages from
   hub.getdbt.com: the hub resolves a version to a git tarball without a content hash Strata
   could pin, so a cache would trust whatever the network returned; vendoring puts the exact code
   in the reviewed repository instead.
4. **Database role.** `<owner>_dbt`: `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
   NOBYPASSRLS`, member of nothing (the owner role is a member of it, so people can read, change
   and drop what dbt built). Per run: `CONNECT, TEMPORARY, CREATE` on the target database,
   `USAGE` + `SELECT` on the chosen source schemas, everything revoked on the others (auth,
   storage, strata and `_cp_*` are never sources), a random password `VALID UNTIL` the run's
   deadline, a role-level `statement_timeout`. An event trigger (`_cp_dbt.guard`, owned by the
   superuser, `SECURITY INVOKER`, pinned `search_path`) refuses any schema the role creates or
   renames to other than `<target>` or `<target>_*`, and extensions, publications,
   subscriptions, servers, languages and event triggers. Afterwards: `NOLOGIN PASSWORD NULL`, its
   sessions ended, `CONNECT/TEMPORARY/CREATE` revoked.
5. **Process.** One process per command: `python -I -c BOOT`, an environment built from nothing
   (PATH, HOME/TMPDIR in the run directory, the DBT_* settings Strata chooses), rlimits (2 GiB
   address space, CPU seconds = the time limit, 512 MiB per written file, 1,024 open files, no
   core), the whole process group killed at the wall-clock limit (`CP_DBT_TIMEOUT_S`, default
   900 s per command). With unprivileged user namespaces (`CP_DBT_SANDBOX=auto|namespace`):
   `unshare --user --map-root-user --net --mount --pid --fork --mount-proc --kill-child`; inside,
   every mount is remounted read-only except the run directory, the data directory, home
   directories and `/dev/shm` are covered by empty tmpfs, so is the work directory
   (`CP_DBT_WORK_DIR`, where other runs keep theirs) with only this run's directory bound back
   in (TM-DBT-9), and the network namespace has no
   interface but a downed loopback. Then the boot code enters a nested user + mount namespace,
   which locks every one of those mounts (none can be unmounted or made writable again from
   inside), and drops every capability (bounding set, `capset`, locked securebits) and sets
   `no_new_privs` before dbt is imported (TM-SANDBOX-10); it refuses to start dbt with any
   capability left. A run's directory is capped as a whole too (2 GB or 200,000 files; the run is
   stopped past it: TM-SANDBOX-12). The database is reached through a Unix socket in the run
   directory that Strata forwards to the database host and port only (doing TLS itself when the
   engine requires it).
6. **Results.** The log is captured, redacted (the run's password, DSNs, tokens) and capped at
   256 KB (the end is kept), streamed into the run's record every two seconds.
   `run_results.json` becomes per-node status and timing; `manifest.json` becomes the lineage
   graph (600 nodes, 20 KB of SQL per node); the raw artifacts are not kept. The run directory is
   deleted.

### Where the process runs: namespace, process, sandbox worker, gVisor

Two independent choices: **where** dbt's process starts (the controller's pod, or a sandbox
worker's), and **how** it is confined there (namespace or process mode, and the container
runtime around it).

| | Namespace mode | Process mode |
|---|---|---|
| What dbt's process gets | its own user, network, mount and PID namespaces: no network but the socket bridge, a read-only filesystem but its run directory, the data, home and work directories covered | a stripped environment, rlimits and the socket bridge; otherwise the pod's user, files and network |
| In the controller's pod (no `CP_SANDBOX_URL`) | where the runtime allows user namespaces | **staging before sandbox workers:** escaped code would run as the control plane, with its secrets and network (residual risk below) |
| On a dbt sandbox worker under runc (`sandbox.enabled`: `cp-control-plane-sandbox-dbt`) | where the runtime allows them; Kubernetes' RuntimeDefault seccomp doesn't, so **staging today** is process mode here | escaped code is in a pod with no platform secrets, no service account token and no tenant data (no data volume at all), which may reach only DNS and the engine's Postgres port; one run at a time, and whatever a run leaves behind is killed when it ends (TM-SANDBOX-11). A worker that can see analytics sessions refuses process-mode dbt |
| On a sandbox worker under gVisor (`sandbox.runtimeClassName: gvisor`) | **yes**: gVisor's kernel offers user namespaces and doesn't apply the pod's seccomp profile to the sandboxed process; `tests/test_sandbox_worker.py` passes inside `runsc` | (only if namespaces were refused) |

With workers, the controller still does everything that needs the platform's credentials: it
fetches and checks the project (steps 1 to 3), prepares and afterwards locks the run's database
role (step 4), and records the results. The worker gets the checked project as a tar.gz (unpacked
again with the same caps), the commands, the engine's host and port, and the run's role and
password (valid until the deadline); it runs the bridge and dbt (step 5), streams the redacted log
and each command's results back, stops at the first failed command or a Python model, and deletes
the run directory. Closing the connection (a cancelled run, a stopped controller) kills the run's
process groups on the worker. A worker that can't be reached, or stops mid-run, fails the run
with "start the run again". The run's log says where it ran: `strata: isolation: namespace; ...;
on a sandbox worker (runtime gvisor)`, and the run's record carries `runtime`.

**Runs are operations** (`strata.dbt.run`: prepare, database, execute, report). One at a time per
project (a lease on the project's dbt row, renewed by the worker's heartbeat); a run whose worker
died is failed as interrupted, never run twice. A person's run wakes a sleeping database; a
scheduled run does not (it is recorded as skipped). A failed run on main raises a
`transformation_failed` alert and logs under service `strata-dbt`.

**Pull requests.** With "Build pull requests" on and the GitHub source, a pull request whose
preview branch is ready gets `dbt build` on `pr-<n>`, reported as the GitHub check run "Strata
dbt build" (texts scrubbed like the integration's own). Forks are off by default, separately from
the integration's own fork setting.

### Row-level security: decision

dbt reads as `<owner>_dbt`, a role RLS applies to. We keep it that way and do **not** offer a
BYPASSRLS or owner-equivalent mode: a project's dbt code runs from a repository (and, with PR
builds, from pull requests); giving it every row of every table would make any contributor's
macro a way to copy protected rows into the analytics schema. Instead, for source tables with RLS
on, the owner chooses per table "Allow dbt to read all rows", which creates a visible policy
`strata_dbt_read ... FOR SELECT TO <owner>_dbt USING (true)` (removable; end users are
unaffected). Without it dbt sees the rows a policy grants its role, none by default, and the
Set-up page says so. Note that views dbt builds are evaluated with the view owner's rights (the
dbt role), so the same applies to people querying them.

## Residual risks

- **No namespaces** (the container runtime refuses `unshare`, as Docker's default seccomp
  profile and many Kubernetes setups do): the process still has a stripped environment, limits
  and only the socket bridge as its database address, but code that escaped dbt's Jinja sandbox
  (jinja2's `SandboxedEnvironment`) would run as the control plane's OS user, with its network
  and files. Run with `CP_DBT_SANDBOX=namespace` to refuse runs instead, allow user namespaces
  for the pod, or run the controller's dbt work on nodes dedicated to it.
  **Staging runs in process mode:** the Helm chart's pods have `seccompProfile: RuntimeDefault`
  (and no capabilities), whose default profile refuses `unshare(CLONE_NEWUSER)`, so
  `CP_DBT_SANDBOX=auto` falls back. Each run's log starts with the mode in use
  (`strata: isolation: process`), the run's record carries it (`isolation`), and the
  Transformations page says so. Recommended before running untrusted repositories there: a
  separate dbt runner pod (no platform secrets or service account token, egress only to the
  engine) or nodes whose runtime allows user namespaces, with `CP_DBT_SANDBOX=namespace` so a
  fallback refuses runs instead of weakening them (docs/threat-model.md, "dbt without namespaces").
  **The dbt sandbox workers are that runner pod** (`sandbox.enabled`, on in staging): process
  mode there leaves escaped code in a pod with nothing of the platform's and no tenant's data
  (TM-SANDBOX-11). What it still sees: the dbt workers' token (a file readable by the uid dbt runs
  as; with it, dbt jobs only, not analytics), and its own run; a run waiting for a slot queues
  rather than fails (TM-SANDBOX-13). Under gVisor
  (`sandbox.runtimeClassName: gvisor`) dbt gets namespace mode back as well; staging turns that on
  once the kind rehearsal has proved gVisor's installer in CI.
- The dbt role can read every row of the source tables it is granted that RLS doesn't hide, and
  write anything in its target schemas: that is its job. Repository write access is trust.
- A run's SQL counts against the project's database like any other client's.

## dbt Cloud: what was confirmed

Docs site `docs.getdbt.com` was not reachable from the build environment, so facts come from dbt
Labs' repositories on GitHub (read 2026-11-27):

- `dbt-labs/dbt-cloud-openapi-spec` (`openapi-v2.yaml`, commit 4bca545, 2026-11-26), the spec
  docs.getdbt.com renders for "API v2" (its `website/src/components/stoplight/index.js` loads that
  file):
  - servers: `https://cloud.getdbt.com/`, `https://{account_prefix}.us1.dbt.com/`,
    `https://emea.dbt.com/`, `https://au.dbt.com/`;
  - security: HTTP bearer (`Authorization: Bearer <token>`);
  - `GET /api/v2/accounts/{account_id}/` (retrieve account);
  - `GET /api/v2/accounts/{account_id}/jobs/` (list jobs: `limit`, `offset`, `order_by`,
    `environment_id`...); response `{data: [...], extra, status}`; a job has `id`, `name`,
    `environment_id`, `project_id`, `execute_steps`, `state` (1 active, 2 deleted), `job_type`;
  - `POST /api/v2/accounts/{account_id}/jobs/{job_id}/run/`, body `TriggerRunRequest` with
    `cause` required (also `git_sha`, `git_branch`, `schema_override`, `steps_override`...);
    response `{data: Run, status}`;
  - `GET /api/v2/accounts/{account_id}/runs/` (`job_definition_id`, `limit`, `order_by` with
    `-` for descending, `status`...), `GET /api/v2/accounts/{account_id}/runs/{id}/`,
    `POST /api/v2/accounts/{account_id}/runs/{run_id}/cancel/`;
  - a run's `status`: 1 Queued, 2 Starting, 3 Running, 10 Success, 20 Error, 30 Cancelled; it
    also has `status_humanized`, `in_progress`, `is_complete`, `is_success`, `is_error`,
    `is_cancelled`, `duration_humanized`, `href`, `git_sha`, `status_message`.
- `dbt-labs/docs.getdbt.com` (commit d6fa3bd):
  - `docs/platform/about-platform/access-regions-ip-addresses.md`: account access URLs
    `ACCOUNT_PREFIX.<cell>.dbt.com` for us1, us5, eu1, au1, jp1 (AWS), us3, eu3, eu4 (GCP),
    us2, eu2, au2 (Azure); single-tenant/VPC accounts use vanity URLs (not accepted by Strata);
  - `docs/dbt-apis/service-tokens.md`: service tokens with permission sets (Job Admin, Job
    Runner, Job Viewer...), optional expiry;
  - `docs/dbt-apis/admin-api.md`: v2 and v3 exist; v3 is recommended but some v2 routes have no
    v3 equivalent; `docs/dbt-apis/rate-limits.md`: 5,000 requests a minute per account on
    `/api/`.

Strata calls only the six endpoints above, against an allow-list: `cloud.getdbt.com`,
`emea.dbt.com`, `au.dbt.com`, or `<prefix>.<cell>.dbt.com` for the documented cells. Assumed, not
confirmed: that the cell-based hosts serve `/api/v2/` under the same paths as `cloud.getdbt.com`
(the spec lists `{account_prefix}.us1.dbt.com` as a server, so it is confirmed for us1 only).
