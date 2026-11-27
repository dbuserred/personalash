"""Where a project's dbt project comes from, unpacked safely into a run's temporary directory.

  * GitHub: the connected repository's tarball at a commit (the production branch's head, or a
    pull request's head), fetched with the GitHub integration's installation token; only the
    configured directory (default `dbt/`) is unpacked.
  * Upload: a .zip the owner uploaded, kept in the control plane (capped).
  * Starter: a small generated project ("staging + mart" over the project's own tables), kept
    like an upload.

Archives are untrusted (TM-DBT-6). Unpacking never trusts a name or a size an archive declares:
absolute paths, `..`, backslashes, NUL and control characters are refused; symbolic links, hard
links, devices and FIFOs are refused; regular files only, each capped, with caps on the number
of files, the bytes written in all, the bytes decompressed in all (a gzip or zip bomb stops at
the cap, not at the end of the stream) and, for a zip, each member's compression ratio. Nothing
is ever written outside the destination: directories are made by us, no link is ever created.

Then the project is checked before dbt sees it (check_project): dbt_project.yml must be there,
its paths must stay inside the project, Python files (Python models) are refused, and packages
must be vendored (packages.yml entries from hub.getdbt.com or git are not downloaded: TM-DBT-3).
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import zipfile
from pathlib import Path

MAX_DOWNLOAD_BYTES = 25 * 1024 ** 2   # a repository tarball, compressed
MAX_UPLOAD_BYTES = 5 * 1024 ** 2      # an uploaded .zip (kept in the control plane)
MAX_STREAM_BYTES = 200 * 1024 ** 2    # bytes decompressed from a tarball in all (skipped members too)
MAX_FILES = 2000
MAX_FILE_BYTES = 2 * 1024 ** 2
MAX_TOTAL_BYTES = 40 * 1024 ** 2      # bytes unpacked in all
MAX_RATIO = 200                       # a zip member's size / its compressed size
MAX_DEPTH = 24
MAX_PATH = 400
PART = re.compile(r"^[^\x00-\x1f\x7f/\\]{1,255}$")
# Every key dbt (1.12) reads a folder from, the renamed and newer ones too (osi-paths: dbt scans it for
# *.json from wherever it points).
PATH_KEYS = ("model-paths", "seed-paths", "test-paths", "analysis-paths", "macro-paths", "snapshot-paths",
             "docs-paths", "asset-paths", "function-paths", "osi-paths", "check-paths", "source-paths", "data-paths")
SINGLE_PATH_KEYS = ("target-path", "log-path", "packages-install-path")
# dbt renders dbt_project.yml and packages.yml with Jinja before it uses a path, so `{{ '/' }}etc`
# passes a check of the text and becomes /etc: paths may not hold Jinja at all.
JINJA = re.compile(r"\{[{%#]")
# Project `flags:` that make dbt run a program: the "v2 parser" is a command line dbt executes
# (dbt/parser/v2.py). The process's environment also turns it off (sandbox.environment).
REFUSED_FLAGS = ("use_v2_parser", "v2_parser")


class SourceError(Exception):
    """The archive or the project can't be used as it is. The message is safe to show."""


def safe_parts(name: str) -> list[str]:
    """The path's components, or SourceError. `a//b/` is a/b; `./a` is a; anything that could
    leave the destination is refused, never normalised away."""
    if not isinstance(name, str) or "\x00" in name or "\\" in name or len(name) > MAX_PATH:
        raise SourceError(f"the archive has an unusable file name: {name[:80]!r}")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        raise SourceError(f"the archive has an absolute path: {name[:80]!r}")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    for p in parts:
        if p == ".." or not PART.match(p):
            raise SourceError(f"the archive has a path that leaves its folder: {name[:80]!r}")
    if len(parts) > MAX_DEPTH:
        raise SourceError(f"the archive nests folders too deeply: {name[:80]!r}")
    return parts


class _Budget:
    def __init__(self):
        self.files, self.bytes = 0, 0

    def take(self, n: int, name: str) -> None:
        self.files += 1
        self.bytes += n
        if self.files > MAX_FILES:
            raise SourceError(f"the dbt project has more than {MAX_FILES} files")
        if n > MAX_FILE_BYTES:
            raise SourceError(f"{name[:120]} is larger than {MAX_FILE_BYTES // 1024 ** 2} MB")
        if self.bytes > MAX_TOTAL_BYTES:
            raise SourceError(f"the dbt project is larger than {MAX_TOTAL_BYTES // 1024 ** 2} MB unpacked")


def _write(dest: Path, parts: list[str], data: bytes) -> None:
    target = dest.joinpath(*parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    # O_EXCL | O_NOFOLLOW: never through a link, never over a file already written.
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


class _Capped(io.RawIOBase):
    """A readable stream that fails once more than `cap` bytes have come out of it."""

    def __init__(self, inner, cap: int):
        self.inner, self.cap, self.n = inner, cap, 0

    def readable(self):
        return True

    def readinto(self, b):
        data = self.inner.read(len(b))
        self.n += len(data)
        if self.n > self.cap:
            raise SourceError(f"the archive unpacks to more than {self.cap // 1024 ** 2} MB")
        b[:len(data)] = data
        return len(data)


def extract_tarball(data: bytes, dest: Path, subdir: str) -> int:
    """GitHub's tarball (`<owner>-<repo>-<sha>/...`): only `subdir`'s files, into `dest`.
    Returns how many files were written."""
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise SourceError(f"the repository archive is larger than {MAX_DOWNLOAD_BYTES // 1024 ** 2} MB")
    want = safe_parts(subdir)
    budget = _Budget()
    stream = io.BufferedReader(_Capped(gzip.GzipFile(fileobj=io.BytesIO(data)), MAX_STREAM_BYTES))
    try:
        with tarfile.open(fileobj=stream, mode="r|") as tf:
            for m in tf:
                try:
                    parts = safe_parts(m.name)
                except SourceError:
                    if _under(m.name, want):
                        raise
                    continue  # a strange name elsewhere in the repository: not ours to unpack
                rel = parts[1:]  # GitHub's top folder
                if rel[:len(want)] != want or len(rel) == len(want) and not m.isdir():
                    continue
                inner = rel[len(want):]
                if not inner:
                    continue
                shown = "/".join(rel)
                if m.issym() or m.islnk():
                    raise SourceError(f"{shown[:120]} is a link: links aren't allowed in the dbt project")
                if m.isdir():
                    continue
                if not m.isfile():
                    raise SourceError(f"{shown[:120]} isn't a regular file")
                budget.take(m.size, shown)
                f = tf.extractfile(m)
                body = f.read(MAX_FILE_BYTES + 1) if f is not None else b""
                if len(body) != m.size:
                    raise SourceError(f"{shown[:120]} is truncated in the archive")
                _write(dest, inner, body)
    except (tarfile.TarError, OSError, EOFError, zipfile.BadZipFile) as exc:
        if isinstance(exc, FileExistsError):
            raise SourceError("the archive names a file twice") from None
        raise SourceError("the repository archive couldn't be read") from None
    if budget.files == 0:
        raise SourceError(f"there is no {subdir}/ folder in the repository at this commit",)
    return budget.files


def _under(name: str, want: list[str]) -> bool:
    parts = [p for p in str(name).split("/") if p]
    return parts[1:1 + len(want)] == want


def check_zip(data: bytes) -> None:
    """An upload, before it is kept: a readable zip within the caps (unpacked to nowhere)."""
    if len(data) > MAX_UPLOAD_BYTES:
        raise SourceError(f"the .zip is larger than {MAX_UPLOAD_BYTES // 1024 ** 2} MB")
    _walk_zip(data, None)


def extract_zip(data: bytes, dest: Path) -> int:
    """An uploaded (or the starter's) .zip into `dest`. A zip whose files all sit in one top folder
    holding dbt_project.yml is unpacked from inside it."""
    return _walk_zip(data, dest)


def _walk_zip(data: bytes, dest: Path | None) -> int:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError):
        raise SourceError("that isn't a .zip file") from None
    infos = zf.infolist()
    if len(infos) > MAX_FILES * 2:
        raise SourceError(f"the .zip has more than {MAX_FILES} files")
    entries = []
    seen = set()
    for info in infos:
        parts = safe_parts(info.filename)
        mode = (info.external_attr >> 16) & 0xFFFF
        kind = stat.S_IFMT(mode)
        shown = "/".join(parts)
        if kind == stat.S_IFLNK:
            raise SourceError(f"{shown[:120]} is a link: links aren't allowed in the dbt project")
        if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise SourceError(f"{shown[:120]} isn't a regular file")
        if info.flag_bits & 0x1:
            raise SourceError("encrypted .zip files aren't supported")
        if info.is_dir() or kind == stat.S_IFDIR or not parts:
            continue
        if shown in seen:
            raise SourceError(f"the .zip names {shown[:120]} twice")
        seen.add(shown)
        if info.file_size > MAX_FILE_BYTES:
            raise SourceError(f"{shown[:120]} is larger than {MAX_FILE_BYTES // 1024 ** 2} MB")
        if info.file_size > 64 * 1024 and info.file_size > MAX_RATIO * max(info.compress_size, 1):
            raise SourceError(f"{shown[:120]} is compressed suspiciously well (a zip bomb?)")
        entries.append((parts, info))
    names = {"/".join(p) for p, _ in entries}
    strip = 0
    if "dbt_project.yml" not in names:
        tops = {p[0] for p, _ in entries if len(p) > 1} | {p[0] for p, _ in entries if len(p) == 1}
        if len(tops) == 1 and f"{next(iter(tops))}/dbt_project.yml" in names:
            strip = 1
    budget = _Budget()
    for parts, info in entries:
        rel = parts[strip:]
        if not rel:
            continue
        budget.take(info.file_size, "/".join(parts))
        try:
            with zf.open(info) as f:
                body = f.read(MAX_FILE_BYTES + 1)
        except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError):
            raise SourceError(f"{'/'.join(parts)[:120]} couldn't be read from the .zip") from None
        if len(body) != info.file_size:  # never trust the declared size
            raise SourceError(f"{'/'.join(parts)[:120]} isn't the size the .zip says")
        if dest is not None:
            try:
                _write(dest, rel, body)
            except FileExistsError:
                raise SourceError("the .zip names a file twice") from None
    if budget.files == 0:
        raise SourceError("the .zip is empty")
    return budget.files


# ---- checking the project -------------------------------------------------------------------------------

def _yaml(path: Path, what: str):
    try:
        import yaml
    except ImportError:  # the `dbt` extra brings PyYAML
        raise SourceError("dbt isn't installed on this server (the `dbt` extra)") from None
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (UnicodeDecodeError, yaml.YAMLError):
        raise SourceError(f"{what} isn't valid YAML") from None


def _inside(root: Path, value, key: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise SourceError(f"dbt_project.yml: {key} must be a relative path")
    if JINJA.search(value):
        raise SourceError(f"dbt_project.yml: {key} ({value[:80]!r}) can't use Jinja: write the folder's relative path")
    try:
        parts = safe_parts(value.strip())
    except SourceError:
        raise SourceError(f"dbt_project.yml: {key} ({value[:80]!r}) must stay inside the project") from None
    if not parts and key in SINGLE_PATH_KEYS:
        raise SourceError(f"dbt_project.yml: {key} can't be the project folder itself")


def check_project(root: Path) -> dict:
    """What dbt will see, checked first. Returns {"name", "profile", "packages": "none"|"local"|"vendored"}."""
    pf = root / "dbt_project.yml"
    if not pf.is_file():
        raise SourceError("there's no dbt_project.yml at the top of the dbt project")
    if pf.stat().st_size > 256 * 1024:
        raise SourceError("dbt_project.yml is larger than 256 KB")
    cfg = _yaml(pf, "dbt_project.yml")
    if not isinstance(cfg, dict):
        raise SourceError("dbt_project.yml must be a mapping (name: ..., profile: ...)")
    for key in PATH_KEYS:
        v = cfg.get(key)
        if v is None:
            continue
        for item in (v if isinstance(v, list) else [v]):
            _inside(root, item, key)
    for key in SINGLE_PATH_KEYS:
        if cfg.get(key) is not None:
            _inside(root, cfg[key], key)
    for item in cfg.get("clean-targets") or []:
        _inside(root, item, "clean-targets")
    flags = cfg.get("flags")
    if flags is not None:
        if not isinstance(flags, dict):
            raise SourceError("dbt_project.yml: flags must be a mapping")
        bad = [str(k) for k in flags if str(k).strip().lower().replace("-", "_") in REFUSED_FLAGS]
        if bad:
            raise SourceError(f"dbt_project.yml: flags: {bad[0][:40]} isn't allowed here: it makes dbt run a program")
    py = [p for p in root.rglob("*.py") if p.is_file()]
    if py:
        raise SourceError(f"{py[0].relative_to(root)}: Python files aren't allowed. Strata runs dbt-postgres, which "
                          "builds SQL models only (Python models need a warehouse that runs Python).")
    name = cfg.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name):
        raise SourceError("dbt_project.yml: name must be a dbt project name (letters, digits, underscores)")
    profile = cfg.get("profile") or name
    if not isinstance(profile, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,63}", profile):
        raise SourceError("dbt_project.yml: profile must be a simple name")
    packages = _packages(root, cfg)
    (root / "profiles.yml").unlink(missing_ok=True)  # never the repository's: Strata writes its own
    return {"name": name, "profile": profile, "packages": packages}


def _packages(root: Path, cfg: dict) -> str:
    """none | local (only `local:` packages inside the project: `dbt deps` runs offline) |
    vendored (packages already installed in packages-install-path, committed)."""
    entries = []
    for fname in ("packages.yml", "dependencies.yml"):
        p = root / fname
        if p.is_file():
            if p.stat().st_size > 64 * 1024:
                raise SourceError(f"{fname} is larger than 64 KB")
            doc = _yaml(p, fname)
            items = doc.get("packages") if isinstance(doc, dict) else None
            if items is None:
                continue
            if not isinstance(items, list):
                raise SourceError(f"{fname}: packages must be a list")
            entries += [e for e in items if isinstance(e, dict)]
    if not entries:
        return "none"
    remote = [e for e in entries if "local" not in e]
    for e in entries:
        if "local" in e:
            _inside(root, e["local"], "packages: local")
    if not remote:
        return "local"
    install = root / str(cfg.get("packages-install-path") or "dbt_packages")
    vendored = install.is_dir() and any((d / "dbt_project.yml").is_file() for d in install.iterdir() if d.is_dir())
    if not vendored:
        first = remote[0]
        what = first.get("package") or first.get("git") or first.get("tarball") or first.get("private") or "a package"
        raise SourceError(
            f"packages.yml lists {str(what)[:80]}, which Strata doesn't download: dbt runs with no internet "
            "access. Vendor your packages instead: run `dbt deps` on your machine and commit the "
            f"{cfg.get('packages-install-path') or 'dbt_packages'}/ folder (take it out of .gitignore).")
    return "vendored"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---- the starter project ---------------------------------------------------------------------------------

def _ident(name: str) -> str:
    s = re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_") or "t"
    return ("t_" + s if s[0].isdigit() else s)[:50]


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def starter_zip(tables: list[dict], schema: str = "public") -> bytes:
    """A small dbt project over the project's own tables: a source per table (up to 12), a staging
    view per table that renames nothing and selects every column, tests on primary keys, and a
    mart per table with a timestamp column (rows per day), or a row-count mart. With no tables yet,
    a seed (a few example customers) stands in for them."""
    tables = [t for t in tables if isinstance(t.get("name"), str)][:12]
    files: dict[str, str] = {}
    files["dbt_project.yml"] = (
        "name: strata_starter\nversion: '1.0'\nprofile: strata\nconfig-version: 2\n\n"
        "model-paths: [models]\nseed-paths: [seeds]\ntest-paths: [tests]\nmacro-paths: [macros]\n\n"
        "models:\n  strata_starter:\n    staging:\n      +materialized: view\n      +schema: staging\n"
        "    marts:\n      +materialized: table\n      +schema: marts\n")
    files["README.md"] = (
        "# Starter dbt project\n\nGenerated by Strata. `models/staging` has one view per table in "
        f"`{schema}` (models build into `analytics_staging`), `models/marts` has tables built from them "
        "(`analytics_marts`). Edit these files, zip the folder and upload it again, or commit it to your "
        "repository's `dbt/` folder.\n")
    if not tables:
        files["seeds/example_customers.csv"] = ("id,name,signed_up_at\n1,Ada,2026-01-03\n2,Grace,2026-01-03\n"
                                                "3,Linus,2026-01-04\n4,Margaret,2026-01-06\n")
        files["models/staging/stg_customers.sql"] = (
            "select id, name, cast(signed_up_at as date) as signed_up_on\nfrom {{ ref('example_customers') }}\n")
        files["models/staging/_staging.yml"] = (
            "version: 2\nmodels:\n  - name: stg_customers\n    description: Example customers (from a seed).\n"
            "    columns:\n      - name: id\n        tests: [unique, not_null]\n")
        files["models/marts/signups_per_day.sql"] = (
            "select signed_up_on as day, count(*) as signups\nfrom {{ ref('stg_customers') }}\ngroup by 1\n")
        return _zip(files)
    src = ["version: 2", "sources:", "  - name: app", f"    schema: {json.dumps(schema)}", "    tables:"]
    stg = ["version: 2", "models:"]
    counts = []
    for t in tables:
        name, model = t["name"], "stg_" + _ident(t["name"])
        cols = [c for c in t.get("columns") or [] if isinstance(c.get("name"), str)][:200]
        src.append(f"      - name: {json.dumps(name)}")
        select = ",\n    ".join(_q(c["name"]) for c in cols) if cols else "*"
        files[f"models/staging/{model}.sql"] = (
            f"-- One row per row of {schema}.{name}.\nselect\n    {select}\nfrom {{{{ source('app', {json.dumps(name)}) }}}}\n")
        stg += [f"  - name: {model}", f"    description: {json.dumps('Staging view of ' + schema + '.' + name)}"]
        pk = [c["name"] for c in cols if c.get("pk")]
        if len(pk) == 1:
            stg += ["    columns:", f"      - name: {json.dumps(pk[0])}", "        tests: [unique, not_null]"]
        ts = next((c["name"] for c in cols if str(c.get("type") or "").startswith(("timestamp", "date"))), None)
        if ts:
            files[f"models/marts/{_ident(name)}_per_day.sql"] = (
                f"select date_trunc('day', {_q(ts)}) as day, count(*) as row_count\n"
                f"from {{{{ ref('{model}') }}}}\ngroup by 1\norder by 1\n")
        counts.append(f"select {json.dumps(name).replace(chr(34), chr(39))} as table_name, count(*) as row_count "
                      f"from {{{{ ref('{model}') }}}}")
    files["models/staging/_sources.yml"] = "\n".join(src) + "\n"
    files["models/staging/_staging.yml"] = "\n".join(stg) + "\n"
    files["models/marts/table_row_counts.sql"] = "\nunion all\n".join(counts) + "\n"
    return _zip(files)


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in sorted(files.items()):
            zf.writestr(name, text)
    return buf.getvalue()
