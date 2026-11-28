# CPRecoveryDrillsStale — recovery drills (HA-09)

**Severity:** warning. A drill scenario hasn't passed this quarter, or has never passed. The
region's recovery record (`GET /v1/platform/recovery-tests`) then says it is **not launch-ready**.

The four scenarios:
- `zone_loss`
- `region_loss`
- `dependency_loss`
- `data_plane_independence`

Each runs in an isolated sandbox built from the running release, in its own process. A drill
never touches live data or the live process's clock.

## Do

Run them. Each takes a few seconds:
- **Console:** sign in as the operator, open the Platform tab, and press each **Run** button.
- **API:** `POST /v1/platform/drills {"scenario": "<name>"}` for each scenario.
- **Every deploy:** `deploy/aws/deploy.sh verify primary` runs all four.

## If one fails

The drill records why, in `details.error` and in its measurements against the targets
(`GET /v1/platform/recovery-tests`):

| Failure | Look at |
|---|---|
| `region_loss`: confirmed writes lost, or old writer not fenced | Tier 0 replication: a release that broke synchronous writes. Treat this as a release-blocking bug. |
| `zone_loss`: workloads not recovered, or endpoints changed | Placement and capacity code in the release |
| `dependency_loss`: behaviour differs from what is published | The degraded-mode code, or the published modes are out of date |
| `data_plane_independence`: new connections not served | The gateway's pushed state (allowances, revocations) |
| An error like `no such table` | The sandbox itself; see the drill code's `_sandbox`. This has happened once, under Helm (fixed). |

A failing drill blocks launch readiness until it passes again. Fix the release, not the drill.

These drills never touch the real backups. The weekly **restore drill** does: it restores the
engine's archive into a throwaway cluster and is recorded beside them (`engine_restore` in
`GET /v1/platform/recovery-tests`, and the report's "Restore drill"), without counting toward
launch readiness. See [restore-drills](restore-drills.md).
