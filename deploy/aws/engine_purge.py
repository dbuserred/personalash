#!/usr/bin/env python3
"""Purge one region's engine archive of everything older than a fresh base backup.

    python3 deploy/aws/engine_purge.py --context <kube context> --bucket <engine bucket> --region <aws region>

Run by `deploy/aws/deploy.sh wipe-projects --purge-engine-backups`, after every project was deleted
and the second typed confirmation, once per region. The CloudNativePG archive (base backups and
WAL in S3) otherwise keeps the deleted projects' data until its retention ends. In order:

  1. Read the engine cluster's archive location from its spec; it must be this region's own engine
     bucket. Everything below happens only under that cluster's exact server prefix
     (<destinationPath>/<serverName>/). Stop if the bucket has S3 Object Lock: it is not bypassed.
  2. Take a fresh on-demand base backup (a CloudNativePG Backup, method barmanObjectStore), wait
     for it to complete and check it is in the bucket. Nothing is deleted before this, and if it
     fails nothing is deleted at all: the cluster stays recoverable from a point with no deleted data.
  3. Delete the older base backups and the WAL older than the new backup's begin WAL with
     `barman-cloud-backup-delete --retention-policy "REDUNDANCY 1"` inside the engine's primary pod
     (the engine's own role may delete objects in its archive). Whatever older object is still
     there afterwards (barman not available, or it failed) is deleted with the AWS CLI, still only
     under the server prefix.
  4. The bucket is versioned, so the deleted objects remain as noncurrent versions and delete
     markers. With the operator's AWS CLI (it needs s3:ListBucketVersions and
     s3:DeleteObjectVersion on the bucket; the engine pod's role deliberately has neither), every
     version and delete marker of the removed objects is permanently deleted, in batches of 1000.
  5. Report the cluster's ContinuousArchiving condition and a summary.

Exit status: 0 done, 1 something failed (the summary says what), 2 stopped before deleting anything.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

WAL = re.compile(r"^[0-9A-F]{24}")


class Stop(Exception):
    """Stop this region before anything is deleted."""


def run(cmd: list[str], *, stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    # nosemgrep: dangerous-subprocess-use-audit -- argument lists, no shell: the operator's kubectl and aws commands built in this script
    r = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:4])} ... failed: {(r.stderr or r.stdout).strip()[:500]}")
    return r


def say(msg: str) -> None:
    print(f"    {msg}", flush=True)


class Region:
    def __init__(self, a):
        self.a = a
        self.k = ["kubectl", "--context", a.context, "-n", a.namespace]
        self.s3 = ["aws", "s3api", "--region", a.region]

    # -- the archive's location -------------------------------------------------------------------
    def cluster(self) -> dict:
        return json.loads(run(self.k + ["get", "cluster", self.a.cluster, "-o", "json"]).stdout)

    def prefix(self, cluster: dict) -> str:
        bos = ((cluster.get("spec") or {}).get("backup") or {}).get("barmanObjectStore") or {}
        dest = bos.get("destinationPath") or ""
        own = f"s3://{self.a.bucket}/"
        if not dest.startswith(own):
            raise Stop(f"the cluster archives to {dest or 'nowhere'!r}, not this region's engine bucket "
                       f"s3://{self.a.bucket}: nothing was touched")
        server = bos.get("serverName") or cluster["metadata"]["name"]
        root = dest[len(own):].strip("/")
        if not server or "/" in server:
            raise Stop(f"unexpected serverName {server!r}: nothing was touched")
        return f"{root}/{server}/" if root else f"{server}/"

    def check_object_lock(self) -> None:
        r = run(self.s3 + ["get-object-lock-configuration", "--bucket", self.a.bucket, "--output", "json"], check=False)
        if r.returncode == 0:
            cfg = (json.loads(r.stdout or "{}").get("ObjectLockConfiguration") or {})
            if cfg.get("ObjectLockEnabled") == "Enabled":
                raise Stop(f"s3://{self.a.bucket} has S3 Object Lock enabled ({json.dumps(cfg.get('Rule') or {})}); "
                           "its retention is not bypassed. Nothing was touched; the archive ages out under the lock.")
            return
        if "ObjectLockConfigurationNotFound" in (r.stderr or ""):
            return
        raise Stop(f"can't check s3://{self.a.bucket} for Object Lock: {(r.stderr or '').strip()[:300]}")

    # -- the fresh base backup --------------------------------------------------------------------
    def take_backup(self, prefix: str) -> dict:
        name = "wipe-purge-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        manifest = {"apiVersion": "postgresql.cnpg.io/v1", "kind": "Backup",
                    "metadata": {"name": name, "labels": {"cp/purpose": "wipe-projects"}},
                    "spec": {"cluster": {"name": self.a.cluster}, "method": "barmanObjectStore"}}
        run(self.k + ["apply", "-f", "-"], stdin=json.dumps(manifest))
        say(f"base backup {name} requested; waiting for it to complete")
        deadline = time.monotonic() + self.a.timeout
        while True:
            st = (json.loads(run(self.k + ["get", "backup", name, "-o", "json"]).stdout).get("status") or {})
            phase = (st.get("phase") or "").lower()
            if phase == "completed":
                break
            if phase == "failed":
                raise Stop(f"base backup {name} failed ({st.get('error', 'no reason given')}): nothing was deleted")
            if time.monotonic() > deadline:
                raise Stop(f"base backup {name} didn't complete in {self.a.timeout:.0f} s (phase {phase or 'none'}): "
                           "nothing was deleted")
            time.sleep(self.a.poll)
        bid, begin = st.get("backupId"), st.get("beginWal")
        if not bid or not begin or not WAL.match(begin):
            raise Stop(f"base backup {name} completed without a backup ID and begin WAL: nothing was deleted")
        info = prefix + f"base/{bid}/backup.info"
        if run(self.s3 + ["head-object", "--bucket", self.a.bucket, "--key", info], check=False).returncode != 0:
            raise Stop(f"base backup {bid} isn't in the bucket ({info}): nothing was deleted")
        say(f"base backup {bid} completed and is in the archive (begin WAL {begin}, "
            f"{st.get('startedAt', '?')} to {st.get('stoppedAt', '?')})")
        return {"name": name, "backup_id": bid, "begin_wal": begin, "started_at": st.get("startedAt"),
                "stopped_at": st.get("stoppedAt")}

    # -- what is older than it ----------------------------------------------------------------------
    def current_keys(self, prefix: str) -> list[str]:
        out = run(self.s3 + ["list-objects-v2", "--bucket", self.a.bucket, "--prefix", prefix, "--output", "json"]).stdout
        return [o["Key"] for o in (json.loads(out or "{}").get("Contents") or [])]

    @staticmethod
    def older(key: str, prefix: str, new: dict) -> str | None:
        """'base' or 'wal' if the key is older than the new backup, else None. Keys outside the
        prefix, timeline history files and anything not recognised are never older."""
        if not key.startswith(prefix):
            return None
        rest = key[len(prefix):]
        if rest.startswith("base/"):
            bid = rest.split("/")[1] if rest.count("/") >= 2 else ""
            return "base" if bid and bid < new["backup_id"] else None
        if rest.startswith("wals/"):
            name = rest.rsplit("/", 1)[-1]
            m = WAL.match(name)
            return "wal" if m and m.group(0) < new["begin_wal"] else None
        return None

    def barman_delete(self, cluster: dict, prefix: str) -> bool:
        pod = (cluster.get("status") or {}).get("currentPrimary")
        if not pod:
            say("no primary pod reported: skipping barman-cloud-backup-delete")
            return False
        bos = cluster["spec"]["backup"]["barmanObjectStore"]
        server = bos.get("serverName") or cluster["metadata"]["name"]
        r = run(self.k + ["exec", pod, "-c", "postgres", "--", "barman-cloud-backup-delete", "--cloud-provider",
                          "aws-s3", "--retention-policy", "REDUNDANCY 1", bos["destinationPath"], server], check=False)
        if r.returncode != 0:
            say(f"barman-cloud-backup-delete failed ({(r.stderr or r.stdout).strip()[:200]}); deleting with the AWS CLI "
                f"under {prefix} instead")
            return False
        return True

    def delete_current(self, keys: list[str], prefix: str) -> None:
        for i in range(0, len(keys), 1000):
            batch = keys[i:i + 1000]
            assert all(k.startswith(prefix) for k in batch)
            self._delete({"Objects": [{"Key": k} for k in batch], "Quiet": True})

    def _delete(self, body: dict) -> int:
        out = run(self.s3 + ["delete-objects", "--bucket", self.a.bucket, "--delete", json.dumps(body),
                             "--output", "json"]).stdout
        errs = (json.loads(out or "{}").get("Errors") or [])
        if errs:
            e = errs[0]
            hint = (" (the operator's AWS credentials need s3:DeleteObjectVersion on the bucket)"
                    if e.get("Code") == "AccessDenied" else "")
            raise RuntimeError(f"{len(errs)} object(s) not deleted, e.g. {e.get('Key')}: {e.get('Code')} "
                               f"{e.get('Message', '')}{hint}")
        return len(body["Objects"])

    def delete_versions(self, prefix: str, new: dict) -> int:
        """Every noncurrent version and delete marker of the removed objects: keys older than the new
        backup, and keys whose latest version is a delete marker (removed by this or an earlier
        retention run). A current version of a live object is never deleted."""
        r = run(self.s3 + ["list-object-versions", "--bucket", self.a.bucket, "--prefix", prefix, "--output", "json"],
                check=False)
        if r.returncode != 0:
            hint = " (the operator's AWS credentials need s3:ListBucketVersions on the bucket)" \
                if "AccessDenied" in (r.stderr or "") else ""
            raise RuntimeError(f"can't list object versions: {(r.stderr or '').strip()[:300]}{hint}")
        doc = json.loads(r.stdout or "{}")
        versions, markers = doc.get("Versions") or [], doc.get("DeleteMarkers") or []
        removed = {m["Key"] for m in markers if m.get("IsLatest")}
        removed |= {v["Key"] for v in versions if self.older(v["Key"], prefix, new)}
        # A current version is never deleted: removed keys have none (purge() checked), and a key
        # with one is a live object.
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]} for v in versions
                  if v["Key"] in removed and not v.get("IsLatest")]
        doomed += [{"Key": m["Key"], "VersionId": m["VersionId"]} for m in markers if m["Key"] in removed]
        doomed = [d for d in doomed if d["Key"].startswith(prefix)]
        n = 0
        for i in range(0, len(doomed), 1000):
            n += self._delete({"Objects": doomed[i:i + 1000], "Quiet": True})
        return n

    # -- the whole thing ----------------------------------------------------------------------------
    def purge(self) -> dict:
        cluster = self.cluster()
        prefix = self.prefix(cluster)
        say(f"archive: s3://{self.a.bucket}/{prefix}")
        self.check_object_lock()
        new = self.take_backup(prefix)
        # From here on, the new backup is in the archive.
        before = self.current_keys(prefix)
        old = {k: self.older(k, prefix, new) for k in before}
        old = {k: kind for k, kind in old.items() if kind}
        bases = {k[len(prefix):].split("/")[1] for k, kind in old.items() if kind == "base"}
        used_barman = self.barman_delete(cluster, prefix) if old else False
        still = [k for k in self.current_keys(prefix) if self.older(k, prefix, new)]
        if still:
            self.delete_current(still, prefix)
        left = [k for k in self.current_keys(prefix) if self.older(k, prefix, new)]
        if left:
            raise RuntimeError(f"{len(left)} older object(s) are still in the archive, e.g. {left[0]}")
        versions = self.delete_versions(prefix, new)
        conds = {c.get("type"): c for c in ((self.cluster().get("status") or {}).get("conditions") or [])}
        arch = conds.get("ContinuousArchiving") or {}
        return {"prefix": prefix, "new_backup": new, "base_backups_removed": len(bases),
                "wal_objects_removed": sum(1 for kind in old.values() if kind == "wal"),
                "objects_removed": len(old), "object_versions_removed": versions,
                "deleted_by": "barman-cloud-backup-delete" + (" and the AWS CLI" if still else "")
                if used_barman else ("the AWS CLI" if old else "nothing to delete"),
                "continuous_archiving": arch.get("status", "not reported"),
                "continuous_archiving_reason": arch.get("message") or arch.get("reason")}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--context", required=True)
    ap.add_argument("--bucket", required=True)
    ap.add_argument("--region", required=True)
    ap.add_argument("--namespace", default="cp")
    ap.add_argument("--cluster", default="engine")
    ap.add_argument("--timeout", type=float, default=3600, help="seconds to wait for the base backup")
    ap.add_argument("--poll", type=float, default=10)
    a = ap.parse_args(argv)
    reg = Region(a)
    try:
        s = reg.purge()
    except Stop as exc:
        say(f"STOPPED: {exc}")
        return 2
    except Exception as exc:  # noqa: BLE001 - the operator reads this
        say(f"FAILED: {exc}")
        return 1
    nb = s["new_backup"]
    say(f"new base backup:          {nb['backup_id']} ({nb['stopped_at'] or nb['started_at'] or '?'})")
    say(f"base backups removed:     {s['base_backups_removed']}")
    say(f"WAL objects removed:      {s['wal_objects_removed']}")
    say(f"object versions removed:  {s['object_versions_removed']} (noncurrent versions and delete markers)")
    say(f"deleted by:               {s['deleted_by']}")
    healthy = s["continuous_archiving"] == "True"
    say(f"continuous archiving:     {s['continuous_archiving']}"
        + (f" ({s['continuous_archiving_reason']})" if s["continuous_archiving_reason"] and not healthy else ""))
    return 0 if healthy else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
