"""The restore drill: proof, every week, that the engine's backups restore (docs/runbooks/restore-drills.md).

Runs in the cluster as the `restore-drill` CronJob (k8s/restore-drill-cronjob.yaml), or by hand
with `deploy/aws/deploy.sh restore-drill [primary|recovery]`. In the region that writes it:

  1. writes a canary row (`cp_restore_canary` in the engine's `postgres` database: an id, a random
     token and the time), switches to a new WAL file and waits until the archiver has shipped it,
     so the row is in the object store before anything is restored;
  2. takes the reference: the canary rows' count and an md5 over them (ids, tokens, times);
  3. creates a throwaway CloudNativePG cluster, `engine-restore-drill`, bootstrapped from the
     engine's object store (the newest base backup, then every archived WAL file: the latest
     point). It has no backup section, so it never writes to the archive, and its service account's
     IAM role (Terraform, restore_drill.tf) may only read it;
  4. once it is ready, runs the same queries there: the rows up to the reference's last id must be
     the same, with the same checksum, and the fresh token must be there. The RTO is the time from
     creating the cluster to that answer;
  5. deletes the cluster (its disks go with it), whatever happened;
  6. reports to the control plane (POST /v1/platform/restore-drills), which records it with the
     HA-09 drills and exports cp_restore_drill_last_success_timestamp and
     cp_restore_drill_duration_seconds on /metrics (CPRestoreDrillStale alerts on them).

In the standby region (MODE=standby, by hand) it writes nothing: the reference comes from the local
replica, and the restore is from the writer's archive (the region-loss case). It doesn't report:
`deploy.sh restore-drill recovery` records the result through the writer.

The last line is always `RESTORE-DRILL-RESULT <json>`; the exit code is 0 only if the drill passed.
Credentials are read from the Kubernetes API (the engine's and the drill cluster's superuser
secrets, which only this job's Role may read) and passed to the driver as arguments, never logged.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.request

SA = "/var/run/secrets/kubernetes.io/serviceaccount"
CNPG = "/apis/postgresql.cnpg.io/v1"
RTO_TARGET_S = 3600  # control_plane/drills.py RESTORE_TARGETS

CANARY_DDL = ("CREATE TABLE IF NOT EXISTS cp_restore_canary ("
              "id bigserial PRIMARY KEY, token text NOT NULL, written_at timestamptz NOT NULL DEFAULT now())")
# Everything up to an id: how many rows, and a checksum over their contents (times in microseconds,
# so the session's time zone doesn't matter).
REFERENCE_SQL = ("SELECT count(*), coalesce(max(id), 0), coalesce(md5(string_agg("
                 "id::text || ':' || token || ':' || (extract(epoch FROM written_at) * 1000000)::bigint::text,"
                 " ',' ORDER BY id)), '') FROM cp_restore_canary WHERE id <= %s")


def config(env=os.environ) -> dict:
    return {
        "namespace": env.get("NAMESPACE", "cp"),
        "mode": env.get("MODE", "writer"),                       # writer | standby
        "source_cluster": env.get("SOURCE_CLUSTER", "engine"),
        "source_path": env["SOURCE_PATH"],                       # s3://<engine bucket>/engine
        "source_server": env.get("SOURCE_SERVER", "engine"),
        "drill_cluster": env.get("DRILL_CLUSTER", "engine-restore-drill"),
        "role_arn": env.get("DRILL_ROLE_ARN", ""),
        "image": env["ENGINE_IMAGE"],
        "storage_class": env.get("STORAGE_CLASS", ""),
        "storage_size": env.get("STORAGE_SIZE", "50Gi"),
        "max_connections": env.get("MAX_CONNECTIONS", "400"),   # recovery needs at least the source's
        "report_url": env.get("REPORT_URL", ""),
        "ready_timeout_s": int(env.get("READY_TIMEOUT_S", "3000")),
        "archive_timeout_s": int(env.get("ARCHIVE_TIMEOUT_S", "300")),
        "region": env.get("REGION", ""),
    }


def cluster_manifest(cfg: dict) -> dict:
    """The throwaway cluster: one instance, restored from the source's object store, archiving nothing."""
    spec = {
        "instances": 1,
        "imageName": cfg["image"],
        "enableSuperuserAccess": True,
        "postgresql": {"parameters": {"max_connections": str(cfg["max_connections"])}},
        "storage": {"size": cfg["storage_size"], **({"storageClass": cfg["storage_class"]} if cfg["storage_class"] else {})},
        "resources": {"requests": {"cpu": "100m", "memory": "512Mi"}},
        "bootstrap": {"recovery": {"source": "drill-source"}},
        "externalClusters": [{
            "name": "drill-source",
            "barmanObjectStore": {"destinationPath": cfg["source_path"], "serverName": cfg["source_server"],
                                  "s3Credentials": {"inheritFromIAMRole": True}, "wal": {"compression": "gzip"}},
        }],
    }
    # Only the platform's metrics queries (deploy.sh cnpg_queries): never the operator's defaults, one
    # of which runs in every database, and the restored copy holds every tenant's.
    spec["monitoring"] = {"disableDefaultQueries": True,
                          "customQueriesConfigMap": [{"name": "cp-cnpg-queries", "key": "queries"}]}
    if cfg["role_arn"]:
        spec["serviceAccountTemplate"] = {"metadata": {"annotations": {"eks.amazonaws.com/role-arn": cfg["role_arn"]}}}
    return {"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
            "metadata": {"name": cfg["drill_cluster"], "namespace": cfg["namespace"],
                         "labels": {"app.kubernetes.io/part-of": "cp-restore-drill"}},
            "spec": spec}


class Kube:
    """The few Kubernetes API calls the drill makes, with this pod's service account."""

    def __init__(self, base: str = "https://kubernetes.default.svc", sa_dir: str = SA):
        self.base = base
        self.token = open(f"{sa_dir}/token").read().strip()
        self.ctx = ssl.create_default_context(cafile=f"{sa_dir}/ca.crt")

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        req = urllib.request.Request(self.base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, {}

    def cluster(self, ns: str, name: str) -> dict | None:
        code, body = self.call("GET", f"{CNPG}/namespaces/{ns}/clusters/{name}")
        return body if code == 200 else None

    def create_cluster(self, ns: str, manifest: dict) -> None:
        code, _ = self.call("POST", f"{CNPG}/namespaces/{ns}/clusters", manifest)
        if code not in (200, 201):
            raise RuntimeError(f"creating cluster {manifest['metadata']['name']}: HTTP {code}")

    def delete_cluster(self, ns: str, name: str) -> None:
        self.call("DELETE", f"{CNPG}/namespaces/{ns}/clusters/{name}")

    def secret(self, ns: str, name: str) -> dict | None:
        code, body = self.call("GET", f"/api/v1/namespaces/{ns}/secrets/{name}")
        if code != 200:
            return None
        return {k: base64.b64decode(v).decode() for k, v in (body.get("data") or {}).items()}


def connect(host: str, creds: dict):
    import psycopg

    return psycopg.connect(host=host, port=5432, dbname="postgres", user=creds["username"],
                           password=creds["password"], sslmode="require", connect_timeout=10, autocommit=True)


def ready(cluster: dict | None) -> bool:
    st = (cluster or {}).get("status") or {}
    if any(c.get("type") == "Ready" and c.get("status") == "True" for c in st.get("conditions") or []):
        return True
    return st.get("phase") == "Cluster in healthy state"


def one(conn, sql: str, args: tuple = ()):
    with conn.cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchone()


def write_canary(conn, token: str, timeout_s: int, sleep=time.sleep, now=time.monotonic) -> str:
    """A fresh row, in a WAL file the archiver has shipped. Returns that WAL file's name."""
    with conn.cursor() as cur:
        cur.execute(CANARY_DDL)
        cur.execute("INSERT INTO cp_restore_canary (token) VALUES (%s)", (token,))
    wal = one(conn, "SELECT pg_walfile_name(pg_current_wal_lsn())")[0]
    one(conn, "SELECT pg_switch_wal()")
    deadline = now() + timeout_s
    while True:
        archived = one(conn, "SELECT coalesce(last_archived_wal, '') FROM pg_stat_archiver")[0] or ""
        # Same timeline: WAL file names sort in order. A .partial or .history name isn't a segment.
        if len(archived) >= 24 and archived[:24] >= wal:
            return wal
        if now() > deadline:
            raise RuntimeError(f"WAL {wal} wasn't archived in {timeout_s} s (last archived: {archived or 'none'}): "
                               "see docs/runbooks/engine-backups.md")
        sleep(5)


def reference(conn, upto: int | None = None) -> dict:
    exists = one(conn, "SELECT to_regclass('public.cp_restore_canary') IS NOT NULL")[0]
    if not exists:
        return {"rows": 0, "max_id": 0, "checksum": ""}
    rows, max_id, checksum = one(conn, REFERENCE_SQL, (upto if upto is not None else 2 ** 62,))
    return {"rows": int(rows), "max_id": int(max_id), "checksum": checksum}


def run(cfg: dict, kube, connect=connect, now=time.monotonic, sleep=time.sleep) -> dict:
    ns, name, writer = cfg["namespace"], cfg["drill_cluster"], cfg["mode"] == "writer"
    measured: dict = {"rto_s": None}
    details: dict = {"mode": cfg["mode"], "source": cfg["source_path"], "cluster": name, "region": cfg["region"]}
    passed, rto = False, 0.0
    token = secrets.token_hex(16)
    created = False
    try:
        src_creds = kube.secret(ns, f"{cfg['source_cluster']}-superuser")
        if not src_creds:
            raise RuntimeError(f"can't read the secret {cfg['source_cluster']}-superuser")
        live = connect(f"{cfg['source_cluster']}-{'rw' if writer else 'r'}.{ns}.svc", src_creds)
        try:
            if writer:
                details["canary_wal"] = write_canary(live, token, cfg["archive_timeout_s"], sleep=sleep, now=now)
            ref = reference(live)
        finally:
            live.close()
        measured["reference_rows"] = ref["rows"]
        if ref["rows"] == 0:
            raise RuntimeError("no canary rows to compare (run the drill in the region that writes first)")
        if kube.cluster(ns, name) is not None:  # a drill that died before cleaning up
            kube.delete_cluster(ns, name)
            for _ in range(60):
                if kube.cluster(ns, name) is None:
                    break
                sleep(5)
        t0 = now()
        kube.create_cluster(ns, cluster_manifest(cfg))
        created = True
        deadline = t0 + cfg["ready_timeout_s"]
        while not ready(kube.cluster(ns, name)):
            if now() > deadline:
                st = (kube.cluster(ns, name) or {}).get("status") or {}
                raise RuntimeError(f"the restored cluster wasn't ready in {cfg['ready_timeout_s']} s "
                                   f"(phase: {st.get('phase') or 'none'}): kubectl -n {ns} describe cluster {name}")
            sleep(10)
        creds = kube.secret(ns, f"{name}-superuser") or src_creds
        try:
            restored = connect(f"{name}-rw.{ns}.svc", creds)
        except Exception:  # noqa: BLE001 - the restored catalog may still carry the source's password
            restored = connect(f"{name}-rw.{ns}.svc", src_creds)
        try:
            got = reference(restored, ref["max_id"])
            fresh = bool(one(restored, "SELECT count(*) FROM cp_restore_canary WHERE token = %s", (token,))[0]) \
                if writer else None
            measured["databases"] = int(one(restored, "SELECT count(*) FROM pg_database WHERE NOT datistemplate")[0])
            measured["in_recovery"] = bool(one(restored, "SELECT pg_is_in_recovery()")[0])
        finally:
            restored.close()
        rto = round(now() - t0, 1)
        measured.update(rto_s=rto, restored_rows=got["rows"], canary_rows_match=got["rows"] == ref["rows"],
                        checksum_match=got["checksum"] == ref["checksum"],
                        fresh_canary_restored=fresh)
        passed = (measured["canary_rows_match"] and measured["checksum_match"] and fresh is not False
                  and rto <= RTO_TARGET_S)
        if not passed:
            details["error"] = "the restored data differs from the reference" if not (
                measured["canary_rows_match"] and measured["checksum_match"] and fresh is not False) \
                else f"the restore took {rto:.0f} s, over the {RTO_TARGET_S} s target"
    except Exception as exc:  # noqa: BLE001 - a drill that breaks fails, with the reason recorded
        details["error"] = f"{exc.__class__.__name__}: {exc}"[:500]
        if created:
            rto = round(now() - t0, 1)
    finally:
        if created and os.environ.get("KEEP_CLUSTER") != "1":
            kube.delete_cluster(ns, name)
            details["cleaned_up"] = True
    return {"passed": bool(passed), "rto_s": rto, "measured": measured, "details": details}


def report(result: dict, url: str, token: str) -> None:
    req = urllib.request.Request(url.rstrip("/") + "/v1/platform/restore-drills", method="POST",
                                 data=json.dumps(result).encode(),
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=30).read()


def main() -> int:
    cfg = config()
    result = run(cfg, Kube())
    if cfg["report_url"]:
        try:
            report(result, cfg["report_url"], os.environ["CP_ADMIN_TOKEN"])
        except Exception as exc:  # noqa: BLE001 - the result line below still says how it went
            result["details"]["report_error"] = f"{exc.__class__.__name__}: {exc}"[:300]
    print(("RESTORE-DRILL-OK" if result["passed"] else "RESTORE-DRILL-FAIL")
          + f" rto={result['rto_s']}s " + (result["details"].get("error") or ""), flush=True)
    print("RESTORE-DRILL-RESULT " + json.dumps(result), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
