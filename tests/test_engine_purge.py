"""deploy/aws/deploy.sh wipe-projects --purge-engine-backups (deploy/aws/engine_purge.py), against
fake aws and kubectl that keep a versioned S3 bucket per region and record every call.

It checks that the engine archives are never touched without the second typed confirmation, in
production or in GitHub Actions; that a fresh base backup is taken and confirmed before anything
is deleted; that deletions stay under the cluster's own server prefix; that the removed objects'
old versions and delete markers go too; and that S3 Object Lock stops it.
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy/aws/deploy.sh"
BUCKETS = {"primary": "cp-staging-use1-engine-backups-1", "recovery": "cp-staging-use2-engine-backups-1"}
NEW_ID, BEGIN = "20261127T030000", "000000010000000000000010"
P = "engine/engine/"

FAKE = r'''#!/usr/bin/env python3
import json, os, sys
tool = os.path.basename(sys.argv[0])
a = sys.argv[1:]
stdin = sys.stdin.read() if tool == "kubectl" and "apply" in a else ""
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps([tool] + a + ([stdin] if stdin else [])) + "\n")
sp = os.environ["FAKE_STATE"]
st = json.load(open(sp))
def save():
    json.dump(st, open(sp, "w"))
def opt(name):
    return a[a.index(name) + 1] if name in a else None
def ctx_slot():
    c = opt("--context") or st["context"]
    return "recovery" if c.endswith("recovery") else "primary"
def bucket_objs(b):
    return st["buckets"].setdefault(b, {})
def current(b, prefix):
    return [k for k, vs in sorted(bucket_objs(b).items()) if k.startswith(prefix) and vs and not vs[-1]["marker"]]
def older(k, prefix="engine/engine/"):
    rest = k[len(prefix):]
    if not k.startswith(prefix):
        return False
    if rest.startswith("base/"):
        return rest.split("/")[1] < st["new_id"]
    if rest.startswith("wals/"):
        n = rest.rsplit("/", 1)[-1]
        return len(n) >= 24 and n[:24] < st["begin"] and all(c in "0123456789ABCDEF" for c in n[:24])
    return False
if tool == "aws":
    if a[:2] == ["ssm", "get-parameter"]:
        print(json.dumps({"regions": {s: {"region": r, "cluster": f"cp-staging-{s}", "engine_bucket": st["names"][s]}
                                      for s, r in (("primary", "us-east-1"), ("recovery", "us-east-2"))}}))
    elif "s3api" in a:
        op = next(x for x in a if x in ("get-object-lock-configuration", "head-object", "list-objects-v2",
                                        "list-object-versions", "delete-objects"))
        b = opt("--bucket")
        if op == "get-object-lock-configuration":
            if st["lock"]:
                print(json.dumps({"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled",
                                  "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 30}}}}))
            else:
                sys.stderr.write("An error occurred (ObjectLockConfigurationNotFoundError)\n"); sys.exit(254)
        elif op == "head-object":
            sys.exit(0 if opt("--key") in current(b, "") else 254)
        elif op == "list-objects-v2":
            print(json.dumps({"Contents": [{"Key": k} for k in current(b, opt("--prefix"))]}))
        elif op == "list-object-versions":
            vs, ms = [], []
            for k, lst in sorted(bucket_objs(b).items()):
                if not k.startswith(opt("--prefix")):
                    continue
                for i, v in enumerate(lst):
                    e = {"Key": k, "VersionId": v["id"], "IsLatest": i == len(lst) - 1}
                    (ms if v["marker"] else vs).append(e)
            print(json.dumps({"Versions": vs, "DeleteMarkers": ms}))
        elif op == "delete-objects":
            body = json.loads(opt("--delete"))
            for o in body["Objects"]:
                lst = bucket_objs(b).setdefault(o["Key"], [])
                if "VersionId" in o:
                    lst[:] = [v for v in lst if v["id"] != o["VersionId"]]
                    if not lst:
                        del bucket_objs(b)[o["Key"]]
                else:
                    st["seq"] += 1
                    lst.append({"id": f"m{st['seq']}", "marker": True})
            save()
            print(json.dumps({}))
elif tool == "kubectl":
    if a[:2] == ["config", "use-context"]:
        st["context"] = a[2]; save()
    elif "current-context" in a:
        print(st["context"])
    elif "exec" in a and "wipe-projects" in " ".join(a):
        print("organization demo (tnt_1): 1 project(s)\n  prj_1  shop  ready")
        if "--yes" in a and st.get("wipe_fails"):
            sys.exit(1)
    elif "exec" in a and "barman-cloud-backup-delete" in a:
        if st["barman"] != "ok":
            sys.stderr.write("barman-cloud-backup-delete: command not found\n"); sys.exit(127)
        b = st["names"][ctx_slot()]
        for k in current(b, "engine/engine/"):
            if older(k):
                st["seq"] += 1
                bucket_objs(b)[k].append({"id": f"m{st['seq']}", "marker": True})
        save()
    elif "get" in a and "cluster" in a and "jsonpath" in " ".join(a):
        print("14d")
    elif "get" in a and "cluster" in a:
        slot = ctx_slot()
        print(json.dumps({"metadata": {"name": "engine"},
                          "spec": {"backup": {"barmanObjectStore": {"destinationPath": st.get("dest", {}).get(slot, f"s3://{st['names'][slot]}/engine")}}},
                          "status": {"currentPrimary": "engine-1", "conditions": [
                              {"type": "ContinuousArchiving", "status": "True"}]}}))
    elif "apply" in a and '"kind": "Backup"' in stdin:
        b = st["names"][ctx_slot()]
        if st["backup"] == "completed":
            for f in ("backup.info", "data.tar.gz"):
                st["seq"] += 1
                bucket_objs(b)[f"engine/engine/base/{st['new_id']}/{f}"] = [{"id": f"v{st['seq']}", "marker": False}]
        save()
    elif "get" in a and "backup" in a:
        print(json.dumps({"status": {"phase": st["backup"], "backupId": st["new_id"], "beginWal": st["begin"],
                                     "startedAt": "2026-11-27T03:00:00Z", "stoppedAt": "2026-11-27T03:02:00Z"}}))
'''


def _archive():
    """Two old base backups, WAL before and after the new backup's begin WAL, a timeline history
    file, an old version left from an earlier retention run, and objects outside the server prefix."""
    objs, n = {}, 0

    def put(key, *versions):
        nonlocal n
        lst = []
        for marker in versions or (False,):
            n += 1
            lst.append({"id": f"v{n}", "marker": marker})
        objs[key] = lst
    for bid in ("20261101T030000", "20261120T030000"):
        put(f"{P}base/{bid}/backup.info")
        put(f"{P}base/{bid}/data.tar.gz", False, False)  # an overwritten object: one noncurrent version
    for seg in range(1, 0x14):
        put(f"{P}wals/0000000100000000/0000000100000000000000{seg:02X}.gz")
    put(f"{P}wals/0000000100000000/000000010000000000000002.00000028.backup")
    put(f"{P}wals/00000002.history")
    put(f"{P}wals/0000000100000000/000000010000000000000000.gz", False, True)  # deleted earlier
    put("engine/otherserver/base/20261101T030000/backup.info")
    put("other/keep.txt")
    return objs, n


@pytest.fixture
def env(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for tool in ("aws", "kubectl"):
        (bin_ / tool).write_text(FAKE)
        (bin_ / tool).chmod(0o755)
    objs, n = _archive()
    state = {"context": "", "names": BUCKETS, "buckets": {b: json.loads(json.dumps(objs)) for b in BUCKETS.values()},
             "seq": n, "lock": False, "backup": "completed", "barman": "ok", "new_id": NEW_ID, "begin": BEGIN}
    (tmp_path / "state").write_text(json.dumps(state))
    e = {k: v for k, v in os.environ.items() if k not in ("GITHUB_ACTIONS", "CP_ENV")}
    return {**e, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_LOG": str(tmp_path / "log"),
            "FAKE_STATE": str(tmp_path / "state")}


def set_state(env, **kw):
    p = Path(env["FAKE_STATE"])
    p.write_text(json.dumps({**json.loads(p.read_text()), **kw}))


def run(env, *args, stdin=""):
    r = subprocess.run(["bash", str(SCRIPT), "wipe-projects", *args], env=env, input=stdin,
                       capture_output=True, text=True, timeout=120)
    log = Path(env["FAKE_LOG"])
    calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    return r, calls, json.loads(Path(env["FAKE_STATE"]).read_text())


def deletions(calls):
    return [c for c in calls if (c[0] == "aws" and "delete-objects" in c)
            or (c[0] == "kubectl" and "barman-cloud-backup-delete" in c)]


def backups_taken(calls):
    return [c for c in calls if c[0] == "kubectl" and "apply" in c and '"kind": "Backup"' in c[-1]]


def current(state, bucket, prefix=""):
    return {k for k, vs in state["buckets"][bucket].items() if k.startswith(prefix) and vs and not vs[-1]["marker"]}


def test_never_without_the_second_typed_confirmation(env):
    for answer in ("", "yes\n", "wipe staging\n", "purge backups\n", "purge backups production\n"):
        r, calls, _ = run(env, "--purge-engine-backups", stdin="wipe staging\n" + answer)
        assert r.returncode != 0 and "engine archives were not touched" in r.stderr, (answer, r.stderr)
        assert any("--yes" in c for c in calls if "wipe-projects" in " ".join(c))  # the wipe itself ran
        assert not backups_taken(calls) and not deletions(calls), answer
        Path(env["FAKE_LOG"]).unlink()


def test_yes_does_not_skip_the_second_confirmation(env):
    r, calls, _ = run(env, "--yes", "--purge-engine-backups", stdin="")
    assert r.returncode != 0 and "engine archives were not touched" in r.stderr
    assert not backups_taken(calls) and not deletions(calls)


def test_never_in_production_or_github_actions(env):
    both = "wipe production\npurge backups production\n"
    r, calls, _ = run({**env, "CP_ENV": "production"}, "--purge-engine-backups", "--yes", stdin=both)
    assert r.returncode != 0 and "never runs in production" in r.stderr and not calls
    r, calls, _ = run({**env, "GITHUB_ACTIONS": "true"}, "--purge-engine-backups", "--yes",
                      stdin="wipe staging\npurge backups staging\n")
    assert r.returncode != 0 and "GitHub Actions" in r.stderr and not calls


def test_not_after_a_wipe_that_did_not_finish(env):
    set_state(env, wipe_fails=True)
    r, calls, _ = run(env, "--purge-engine-backups", stdin="wipe staging\npurge backups staging\n")
    assert r.returncode != 0 and "engine archives were not touched" in r.stderr
    assert not backups_taken(calls) and not deletions(calls)


def _check_purged(r, calls, state):
    assert r.returncode == 0, r.stdout + r.stderr
    for slot, bucket in BUCKETS.items():
        ctx = f"cp-staging-{slot}"
        mine = [i for i, c in enumerate(calls) if ctx in c or (c[0] == "aws" and bucket in c)]
        taken = [i for i in mine if calls[i] in backups_taken(calls)]
        done = [i for i in mine if "get" in calls[i] and "backup" in calls[i]]
        seen = [i for i in mine if "head-object" in calls[i]]
        removed = [i for i in mine if calls[i] in deletions(calls)]
        assert len(taken) == 1 and done and seen and removed, slot
        assert taken[0] < done[0] < seen[0] < min(removed), slot  # the new backup first, confirmed
        for i in removed:
            if "delete-objects" in calls[i]:
                body = json.loads(calls[i][calls[i].index("--delete") + 1])
                assert all(o["Key"].startswith(P) for o in body["Objects"]), body
        left = current(state, bucket)
        assert not [k for k in left if k.startswith(P + "base/") and NEW_ID not in k], left
        wals = sorted(k for k in left if k.startswith(P + "wals/0000000100000000/"))
        assert wals and all(k.rsplit("/", 1)[1][:24] >= BEGIN for k in wals), wals
        assert {P + "wals/00000002.history", P + f"base/{NEW_ID}/backup.info", "other/keep.txt",
                "engine/otherserver/base/20261101T030000/backup.info"} <= left
        # No old version or delete marker of a removed object is left; live objects keep theirs.
        for k, vs in state["buckets"][bucket].items():
            if k.startswith(P) and k not in left:
                pytest.fail(f"{k} still has {len(vs)} version(s)")
        assert all(len(vs) == 1 for k, vs in state["buckets"][bucket].items() if k in left)
    assert r.stdout.count("object versions removed") == 2 and r.stdout.count("continuous archiving:     True") == 2
    assert f"new base backup:          {NEW_ID}" in r.stdout and "base backups removed:     2" in r.stdout


def test_purge_takes_a_new_backup_first_then_removes_older_data_and_its_versions(env):
    r, calls, state = run(env, "--purge-engine-backups", stdin="wipe staging\npurge backups staging\n")
    _check_purged(r, calls, state)
    assert any("barman-cloud-backup-delete" in c for c in calls)
    assert "WAL objects removed:      16" in r.stdout  # segments 01-0F and the .backup label


def test_without_barman_it_deletes_with_the_aws_cli_under_the_prefix_only(env):
    set_state(env, barman="missing")
    r, calls, state = run(env, "--purge-engine-backups", stdin="wipe staging\npurge backups staging\n")
    _check_purged(r, calls, state)
    assert "deleting with the AWS CLI under engine/engine/" in r.stdout


def test_object_lock_stops_it_before_anything(env):
    set_state(env, lock=True)
    r, calls, state = run(env, "--purge-engine-backups", stdin="wipe staging\npurge backups staging\n")
    assert r.returncode != 0 and "Object Lock" in r.stdout and "not bypassed" in r.stdout
    assert not backups_taken(calls) and not deletions(calls)
    objs, _ = _archive()
    assert all(state["buckets"][b] == objs for b in BUCKETS.values())


def test_a_failed_base_backup_deletes_nothing(env):
    set_state(env, backup="failed")
    r, calls, _ = run(env, "--purge-engine-backups", stdin="wipe staging\npurge backups staging\n")
    assert r.returncode != 0 and "nothing was deleted" in r.stdout
    assert backups_taken(calls) and not deletions(calls)


def test_an_archive_outside_the_regions_bucket_is_not_touched(env):
    set_state(env, dest={"primary": "s3://someone-elses-bucket/engine", "recovery": "s3://someone-elses-bucket/engine"})
    r, calls, _ = run(env, "--purge-engine-backups", stdin="wipe staging\npurge backups staging\n")
    assert r.returncode != 0 and "not this region's engine bucket" in r.stdout
    assert not backups_taken(calls) and not deletions(calls)
