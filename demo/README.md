# Laptop demo

The whole control plane on a MacBook (Apple silicon or Intel), with real Postgres, a real Vault and
a mail catcher, plus a guided tour that shows what the platform does through its public API.

## Before the demo

1. **Install Docker:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) or
   [OrbStack](https://orbstack.dev). Nothing else is needed: no Python, Postgres or Vault on the Mac.
2. **Give Docker at least 4 GB of memory:** Docker Desktop → Settings → Resources.
3. **Build and start everything once** (the first build takes a few minutes; afterwards it starts
   in seconds):

   ```bash
   git clone https://github.com/dbuserred/personalash && cd personalash
   demo/demo.sh up
   ```

4. **No network needed after this:** once the image is built, `demo/demo.sh` runs offline. If it
   can't rebuild, it starts the image built earlier. Don't run `docker system prune` before the talk:
   it deletes that image.
5. **Rehearse:** `demo/demo.sh` runs the full show. `demo/demo.sh reset` wipes all data afterwards,
   so the real run starts clean.

## Run the show

```bash
demo/demo.sh
```

It starts whatever isn't running and then runs the tour. The tour pauses before each chapter (press
⏎ to go on), so you can talk, switch to the browser, and come back.

| | Open in the browser | |
|---|---|---|
| Console | http://localhost:8080/console | Sign in as Dana or Acme with the tokens the tour prints (`demo/demo.sh tokens` lists them), or `demo-admin` for the operator view |
| API docs | http://localhost:8080/docs | Every endpoint the console, CLI, SDK, Terraform and MCP use |
| Email | http://localhost:8025 | The verification email the sign-up sends |
| Vault | http://localhost:8200/ui | Token `demo-root`: Acme's key and the policy the tour revokes |
| Postgres | `localhost:15432` | Paste the `psql …` line the tour prints, or use `demo/demo.sh psql` (no `psql` needed on the Mac) |

The console refreshes itself every 3 seconds. Keep it open beside the terminal and the audience sees
each change land: projects appear, endpoints suspend and resume, and a key goes `sealed`, then
`active` again.

## The tour

| # | Chapter | What the audience sees | Requirements |
|---|---|---|---|
| 0 | The platform | Region, release digest, the engines joined through one adapter contract | |
| 1 | Sign-up to a query | Email sign-up (no card) → a project from the `web-app` template → SQL on real Postgres, in about 3 s. The verification email shows up in Mailpit and is followed. | TEN-04 PRJ-01 PRJ-05 FIN-03 |
| 2 | Environments are branches | `development` is a copy of production with its own endpoint and credentials; dropping a table there leaves production alone | PRJ-06 |
| 3 | Scale to zero | A suspended endpoint refuses logins; the next connection resumes it in about 1 s, with the same address and password; usage is metered | SUB-03 FIN-01 FIN-02 |
| 4 | Guardrails | A dry-run estimate, then refusals that name the reason and the next step; another tenant's project is indistinguishable from a missing one | CX-02 LIM-02 FIN-02 TEN-01 |
| 5 | Agents | An agent with viewer access acts for a person through token exchange and the MCP server; a change only the person may make is refused | TEN-03 API-05 |
| 6 | Point-in-time restore | Acme (a contracted tenant) loads 500 orders, runs `DELETE FROM orders`, and restores to the second before: 525 rows come back in a new branch | TEN-04 DAT-01 DAT-02 |
| 7 | Customer-managed keys | Acme connects a key in its own Vault, then revokes it: data is cut off and sealed in about 10 s (published bound: 10 minutes). Restoring the policy brings every row back. | CMP-02 |
| 8 | Control plane outage | `docker compose stop api controller`: the application keeps reading and writing its database. Starting them again, management works at once. | HA-03 |
| 9 | Operator view | Availability against target, all four recovery drills (zone loss, region loss with fencing, dependency loss, data-plane independence), degraded modes, compliance controls | HA-01 HA-06 HA-09 CMP-04 |

Run part of it again with `demo/demo.sh tour <chapter>` (`demo/demo.sh tour --list`). A chapter that
needs an earlier one (most need `signup`) runs it first if needed. `demo/demo.sh outage` runs
chapter 8, which needs the host to stop and start containers.

## Commands

| Command | |
|---|---|
| `demo/demo.sh` | Start everything and run the tour |
| `demo/demo.sh up` | Start everything and print the addresses |
| `demo/demo.sh tour [chapter …]` | Run the tour, or chosen chapters |
| `demo/demo.sh outage` | Stop the control plane, show the data plane serving, then start it again |
| `demo/demo.sh tokens` | The tokens to sign in to the console as Dana, Acme or the operator |
| `demo/demo.sh psql [dev\|acme]` | A `psql` session on Dana's (default) or Acme's database, run inside the Postgres container |
| `demo/demo.sh status` / `logs` | What is running / follow the API and controller logs |
| `demo/demo.sh down` | Stop everything and keep the data |
| `demo/demo.sh reset` | Stop everything and delete all data, keys and tour state |

## What's running

`demo/compose.yaml` holds seven services:

- `metadata`: Postgres 16, the control plane's own store.
- `mercury`: Postgres 16, where customer databases, branches and endpoint roles live. It's published on `:15432`, the address customers are given (`CP_MERCURY_PUBLIC_ADDRESS`).
- `vault`: Vault in dev mode, standing in for a customer's key service.
- `mailpit`: catches outgoing email.
- `api`: the management API, console and MCP server, with two worker processes.
- `controller`: the controller loop, in its own container as in the Helm chart.
- `tour`: started on demand.

The API and controller use the same image the Helm chart deploys (`Dockerfile`), built natively for
the Mac's architecture.

The demo shortens a few intervals so changes show up while you watch:
- The customer-managed key is checked every 10 s instead of 60 s.
- Periodic sweeps run every 10 s.
- Metering runs every 15 s.

It also allows private addresses for the key service and webhooks, because everything runs on one
machine. Production keeps the defaults.

CI runs this same demo on every pull request (`demo` job), plus an arm64 build of the image (`image-arm64` job).

## Troubleshooting

- **"port is already allocated":** something else uses a port. Pick others, for example
  `DEMO_API_PORT=9080 DEMO_PG_PORT=25432 demo/demo.sh`. You can also set `DEMO_VAULT_PORT` and
  `DEMO_MAIL_PORT`.
- **Docker isn't running:** start Docker Desktop or OrbStack, wait for it to say it's running, then
  run the command again.
- **The tour stopped with a failed check:** `demo/demo.sh logs` shows the API and controller.
  `demo/demo.sh reset && demo/demo.sh` starts over from nothing.
- **Colima:** this works too: `colima start --cpu 4 --memory 6`. Colima needs the Compose plugin as
  well (`brew install docker-compose`, then follow its note on linking it as a Docker plugin).
- **The tour printed tokens but the console says "not authorized":** the tokens belong to this
  run's data. After `demo/demo.sh reset`, run the tour again for new ones.
