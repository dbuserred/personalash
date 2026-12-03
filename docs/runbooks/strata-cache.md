# CPStrataCacheDown / CPStrataCacheMemoryHigh / CPStrataCacheMeterStale / CPStrataCacheUsersFailing

Strata Cache ([docs/strata.md, "Cache"](../strata.md#cache)) is one Valkey shared by every project
that enables Cache (`statefulset/strata-cache` in namespace `cp-cache`, with its append-only file on
a volume), its metrics exporter (a sidecar, job `strata-cache`), and the TLS proxy for direct
Redis-protocol connections (`deploy/cache-proxy`, behind a Network Load Balancer on AWS). Each
project is a Valkey ACL user restricted to its own key prefix `p:<project>:`. The control plane
signs in as `cp-admin` (its password: `CP_STRATA_CACHE_PASSWORD` in `cp-secrets`, kept in the
`strata-cache-users` secret in `cp-cache`).

**Severity:**
- **CPStrataCacheDown (page):** the cache is offered but Valkey doesn't answer the exporter. Every
  project's HTTP API calls fail with 503 and direct connections are refused.
- **CPStrataCacheMemoryHigh (warning):** used memory is over 80% of `maxmemory`. With
  `noeviction`, at 100% every project's writes are refused (reads and deletes still work).
- **CPStrataCacheMeterStale (warning):** the controller's cache pass hasn't measured some project
  for over 10 minutes. That pass also enforces the per-project memory quotas and re-creates the
  projects' ACL users after a Valkey restart, so quotas may be exceeded and, after a restart,
  projects may be locked out.
- **CPStrataCacheUsersFailing (warning):** the control plane couldn't bring some projects' ACL users
  to their desired state (on, off while paused, read-and-delete over quota). A paused project's user
  that stays on keeps accepting connections.

## Check

```bash
kubectl -n cp-cache get pods -o wide                         # strata-cache-0, cache-proxy-*
kubectl -n cp-cache logs statefulset/strata-cache -c valkey --tail=100
kubectl -n cp-cache logs deploy/cache-proxy --tail=100        # refusals: project, address, reason (no secrets)
kubectl -n cp-cache get pvc                                   # the AOF volume: Bound? full?
kubectl -n cp-cache describe pod strata-cache-0 | grep -A5 -i oom
deploy/aws/deploy.sh sql primary -c "select project_id, acl_state, over_quota, used_bytes, measured_at, last_error from strata_caches order by measured_at nulls first limit 20"
```

`last_error` says what the cache answered when a project's ACL user couldn't be changed; the
controller's log has `cache pass` lines (`kubectl -n cp logs deploy/cp-control-plane-controller`).

## Mitigate

**Down.** A crash-looping Valkey is usually its volume (full, or the AOF damaged after a node
failure: the log says `Bad file format reading the append only file`). Full volume: grow the PVC
(`cp-gp3` allows expansion). Damaged AOF: scale the StatefulSet to 0, run `valkey-check-aof --fix`
on the volume from a debug pod with the same image, scale back to 1. After any restart the projects'
ACL users are gone until the controller's next cache pass (every 30 seconds) re-creates them from
the store; HTTP calls get 503 until then. Nothing else to do.

**Memory high.** Find the largest projects (the query above, `order by used_bytes desc`). Each is
held to its plan's quota, so the sum of quotas has outgrown the cluster: raise `maxmemory`
(`STRATA_CACHE_MAXMEMORY_STAGING` in deploy.sh, with the pod's memory request and limit) and
redeploy, or move the largest Pro projects to a dedicated instance once that exists (docs/strata.md,
"Cache", Pro). Don't switch to an evicting policy: it would evict one project's keys for another's
writes.

**Meter stale.** The controller is stalled ([controller-stalled](controller-stalled.md)) or the
cache is down (above). A pass that runs but is slow: many keys, or very large ones; it measures
every key exactly (`MEMORY USAGE ... SAMPLES 0`, every element of an aggregate) in a script on the
server, 200 keys a call, so a pass is one SCAN of the whole keyspace and a very large key holds the
server while it is measured (`SLOWLOG GET` as `cp-admin` shows the `EVAL`s that took longest).

**Users failing.** Usually the cache was down (above): once it answers, the next pass converges.
Otherwise the `last_error` names the refusal; an unexpected one (an ACL rule the server rejects
after an upgrade) needs a code fix in `control_plane/strata/cache/acl.py`.

**Turning the cache off** (CP_STRATA_CACHE=off, deploy config `strata_cache.enabled: false`) hides it
from customers and removes the TLS proxy; the cache and its volume stay, so turning it back on loses
nothing. Projects that had it keep their row; deleting a project still deletes its keys.
