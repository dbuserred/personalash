"""Notebooks for a Strata project: an ordered list of cells (SQL on the project's Postgres, DuckDB on
an analytics session, Teradata SQL on Elastic Compute, and Markdown notes), run one at a time or
all in order, with `{{name}}` parameters and, optionally, each cell's last result saved with it.

Where things live. A notebook and its cells are control-plane rows (StrataNotebook,
StrataNotebookCell), like dashboards: resetting or restoring `main` doesn't take them back in time.
Saving is optimistic: every save names the `version` it was made from, and a save from a stale
version is refused with 409 and the current version, so two tabs (or two people) never silently
overwrite each other. Saved outputs are capped (SAVED_ROWS rows, SAVED_BYTES of JSON per cell) and
readable by whoever can read the project (they may hold the data a query returned).

How cells run: through the same paths, limits and checks as the pages they stand for.
  * SQL: like the AI tools' read-only SQL (tools.py, TM-AI-3): one statement, as the project's
    `<owner>_readonly` role, in a READ ONLY transaction, a prepared statement, under the data
    plane's statement_timeout and wall-clock deadline, rows streamed and capped (MAX_ROWS,
    MAX_RESULT_BYTES, MAX_CELL_BYTES). Viewers may run it (strata:RunNotebook and
    strata:ExecuteSql). "Allow changes" runs it as the owner, as the SQL editor does, and so needs
    what the SQL editor needs: editor access and strata:RevealKeys (the SQL editor runs with the
    service key); its SQL's digest goes to the audit trail.
  * Analytics: the analytics session runner (analytics.py): a separate, sandboxed DuckDB process
    on a read-only connection (read-write with "Allow changes"), the shared sample datasets
    readable. Editors, like the Analytics page.
  * Teradata: the Elastic Compute query path (ec.py, teradata/): only with a Teradata system
    attached; editors; strata:QueryTeradata, or strata:ExecuteTeradataStatement with "Allow changes".
  * Markdown never runs; the console renders it without HTML (notebooks.js).
There is no Python cell: Strata has no general-purpose code sandbox to reuse (the dbt sandbox runs
dbt only), and a notebook is not a reason to add a new code-execution surface.

Parameters. `{{name}}` placeholders (defined at the top of the notebook) become the engine's own
parameter markers ($1, $2 for Postgres and DuckDB, ? for Teradata) and their values are sent as
bound parameters, never spliced into the SQL text. A placeholder inside a quoted string, a quoted
identifier or a dollar-quoted body is refused (it can't be a parameter there), and so is SQL that
mixes placeholders with markers of its own. Placeholders in comments are left alone.

Runs are rate limited per project (shared.Window, across the region's API replicas with Valkey).
"Run all" runs the saved cells in order and stops at the first error; the console runs cells one
request at a time so it can stop between them (cancel). A statement already running finishes
within its statement timeout and deadline.
"""
from __future__ import annotations

import json
import re
import time
from datetime import date
from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update

from .. import clock, errors, shared
from ..api.deps import CTX, DB
from ..models import Project, Resource, StrataNotebook, StrataNotebookCell

router = APIRouter(prefix="/strata/v1", tags=["strata notebooks"])

KINDS = ("sql", "analytics", "teradata", "markdown")
RUNNABLE = ("sql", "analytics", "teradata")
KIND_NAMES = {"sql": "SQL (Postgres)", "analytics": "Analytics (DuckDB)", "teradata": "Teradata", "markdown": "Markdown"}
PARAM_TYPES = ("text", "number", "date")
CHARTS = ("table", "line", "bar")
MAX_NOTEBOOKS = 200          # per project
MAX_CELLS = 200              # per notebook
MAX_SOURCE = 100 * 1024      # bytes of one cell's source
MAX_TOTAL_SOURCE = 2 * 1024 ** 2  # bytes of a notebook's sources in all (what an import accepts)
MAX_PARAMS = 50
MAX_PARAM_VALUE = 10_000     # characters of a parameter's value
SAVED_ROWS = 100             # rows a saved output keeps
SAVED_BYTES = 256 * 1024     # bytes of JSON a saved output keeps
MAX_IMPORT_BYTES = 2 * 1024 ** 2
RUNS_PER_MINUTE = 60         # cell runs per project (every replica's together, with Valkey)
PARAM_NAME = r"^[A-Za-z_][A-Za-z0-9_]{0,62}$"
PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]{0,62})\s*\}\}")
NUMBER = re.compile(r"^-?(\d+(\.\d*)?|\.\d+)([eE][-+]?\d+)?$")
DOLLAR_TAG = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")
OPTION_KEYS = {"writes", "session_id", "chart", "x", "y"}

_runs = shared.Window("notebooks")


# ---- parameters ----------------------------------------------------------------------------------

def _segments(sql: str) -> list[tuple[str, str]]:
    """The SQL split into (kind, text): code, string ('...', E'...'), ident ("..."), dollar
    ($tag$...$tag$) and comment (-- and /* */, nested as in Postgres). Unterminated quotes and
    comments run to the end of the text."""
    out: list[tuple[str, str]] = []
    n, i, start = len(sql), 0, 0

    def flush(upto: int):
        if upto > start:
            out.append(("code", sql[start:upto]))

    while i < n:
        c = sql[i]
        if sql.startswith("--", i):
            flush(i)
            j = sql.find("\n", i)
            j = n if j < 0 else j
            out.append(("comment", sql[i:j]))
            i = start = j
            continue
        if sql.startswith("/*", i):
            flush(i)
            depth, j = 1, i + 2
            while j < n and depth:
                if sql.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif sql.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append(("comment", sql[i:j]))
            i = start = j
            continue
        if c in ("'", '"'):
            flush(i)
            backslash = c == "'" and i > 0 and sql[i - 1] in "eE" and (i < 2 or not (sql[i - 2].isalnum() or sql[i - 2] == "_"))
            j = i + 1
            while j < n:
                if backslash and sql[j] == "\\":
                    j += 2
                    continue
                if sql[j] == c:
                    if j + 1 < n and sql[j + 1] == c:
                        j += 2
                        continue
                    break
                j += 1
            j = min(j + 1, n)
            out.append(("string" if c == "'" else "ident", sql[i:j]))
            i = start = j
            continue
        if c == "$" and not (i > 0 and (sql[i - 1].isalnum() or sql[i - 1] == "_")):
            m = DOLLAR_TAG.match(sql, i)
            if m:
                flush(i)
                end = sql.find(m.group(0), m.end())
                j = n if end < 0 else end + len(m.group(0))
                out.append(("dollar", sql[i:j]))
                i = start = j
                continue
        i += 1
    flush(n)
    return out


def placeholders(sql: str) -> list[str]:
    """The parameter names a cell's SQL uses (outside strings and comments), in order, once each."""
    seen: list[str] = []
    for kind, text in _segments(sql or ""):
        if kind == "code":
            for m in PLACEHOLDER.finditer(text):
                if m.group(1) not in seen:
                    seen.append(m.group(1))
    return seen


def _value(p: dict, raw, kind: str):
    """A parameter's value as its type says, for `kind`'s driver: numbers are numbers for DuckDB and
    Teradata (Postgres gets their text and infers the type from the query)."""
    name, typ = p["name"], p.get("type") or "text"
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (str, int, float)):
        raise errors.InvalidRequest(f"parameter {name}: send its value as a string")
    s = str(raw)
    if len(s) > MAX_PARAM_VALUE:
        raise errors.InvalidRequest(f"parameter {name} is longer than {MAX_PARAM_VALUE} characters")
    if typ == "number":
        s = s.strip()
        if not NUMBER.match(s):
            raise errors.InvalidRequest(f"parameter {name} must be a number", next_step="Enter digits, e.g. 42 or 3.5.")
        if kind == "sql":
            return s
        return int(s) if re.match(r"^-?\d+$", s) else float(s)
    if typ == "date":
        s = s.strip()
        try:
            date.fromisoformat(s)
        except ValueError:
            raise errors.InvalidRequest(f"parameter {name} must be a date (YYYY-MM-DD)") from None
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", s):
            raise errors.InvalidRequest(f"parameter {name} must be a date (YYYY-MM-DD)")
        return s
    return s


def bind(sql: str, kind: str, defs: list[dict], values: dict | None) -> tuple[str, list | None]:
    """The SQL with each `{{name}}` replaced by `kind`'s own parameter marker, and the values in
    marker order (None: the SQL has no placeholders and runs as written). Values are never put in
    the SQL text."""
    values = values or {}
    segs = _segments(sql)
    if not any(k == "code" and PLACEHOLDER.search(t) for k, t in segs):
        return sql, None
    for k, t in segs:
        if k in ("string", "ident", "dollar") and PLACEHOLDER.search(t):
            raise errors.InvalidRequest(
                "a {{name}} placeholder inside quotes isn't a parameter",
                next_step="Put it outside the quotes and let the parameter carry the text, e.g. "
                          "name like '%' || {{q}} || '%' (Postgres), or remove the quotes around it.")
        if k == "code":
            rest = PLACEHOLDER.sub("", t)
            if kind in ("sql", "analytics") and re.search(r"\$\d", rest):
                raise errors.InvalidRequest("this SQL mixes {{name}} placeholders with $1-style parameters",
                                            next_step="Use {{name}} placeholders only.")
            if kind in ("teradata", "analytics") and "?" in rest:
                raise errors.InvalidRequest("this SQL mixes {{name}} placeholders with ? parameters",
                                            next_step="Use {{name}} placeholders only.")
    by_name = {p["name"]: p for p in defs}
    order: list[str] = []      # Postgres and DuckDB: $n per distinct name
    params: list = []          # Teradata: one ? per occurrence
    parts: list[str] = []

    def val(name: str):
        p = by_name.get(name)
        if p is None:
            raise errors.InvalidRequest(f"{{{{{name}}}}} isn't a parameter of this notebook",
                                        next_step="Add it under Parameters at the top of the notebook.")
        raw = values[name] if name in values else p.get("default")
        if raw is None:
            raise errors.InvalidRequest(f"parameter {name} has no value", next_step="Give it a value or a default.")
        return _value(p, raw, kind)

    for k, t in segs:
        if k != "code":
            parts.append(t)
            continue

        def marker(m):
            name = m.group(1)
            if kind == "teradata":
                params.append(val(name))
                return "?"
            if name not in order:
                order.append(name)
                params.append(val(name))
            return f"${order.index(name) + 1}"

        parts.append(PLACEHOLDER.sub(marker, t))
    return "".join(parts), params


# ---- validation and views ------------------------------------------------------------------------

class ParamIn(BaseModel):
    name: str = Field(pattern=PARAM_NAME)
    type: Literal["text", "number", "date"] = "text"
    default: str | None = Field(default=None, max_length=MAX_PARAM_VALUE)


class CellIn(BaseModel):
    id: str | None = Field(default=None, max_length=32, description="An existing cell's ID (keeps its saved output)")
    kind: Literal["sql", "analytics", "teradata", "markdown"] = "sql"
    source: str = ""
    options: dict = Field(default_factory=dict)


class NotebookIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    params: list[ParamIn] = Field(default_factory=list)
    cells: list[CellIn] = Field(default_factory=list)
    save_outputs: bool = True


class NotebookSave(NotebookIn):
    version: int = Field(ge=1, description="The version this save was made from")


class NotebookPatch(BaseModel):
    version: int = Field(ge=1)
    title: str | None = Field(default=None, min_length=1, max_length=200)
    save_outputs: bool | None = None


class DuplicateIn(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)


class RunIn(BaseModel):
    params: dict = Field(default_factory=dict, description="Parameter values by name (defaults otherwise)")
    source: str | None = Field(default=None, description="Run this text instead of the saved source "
                                                          "(its output is saved only if it matches)")
    kind: Literal["sql", "analytics", "teradata", "markdown"] | None = None
    options: dict | None = None


class RunAllIn(BaseModel):
    params: dict = Field(default_factory=dict)


# Control characters and the other line breaks (NEL, LINE/PARAGRAPH SEPARATOR): in a title they
# would end the `-- title` comment of the .sql export and let the rest run as SQL (TM-NB-7).
_TITLE_BREAKS = re.compile("[\x00-\x1f\x7f\x85\u2028\u2029]+")


def _title(t: str) -> str:
    t = _TITLE_BREAKS.sub(" ", t or "").strip()
    if not t:
        raise errors.InvalidRequest("give the notebook a title")
    return t[:200]


def _options(kind: str, o: dict | None) -> dict:
    """Only the options Strata knows, checked; anything else is dropped."""
    o = o or {}
    out: dict = {}
    if kind != "markdown" and o.get("writes") is True:
        out["writes"] = True
    if kind == "analytics" and isinstance(o.get("session_id"), str) and re.match(r"^[a-z]{3}_[0-9a-f]{20}$", o["session_id"]):
        out["session_id"] = o["session_id"]
    if kind in ("sql", "analytics", "teradata") and o.get("chart") in CHARTS:
        out["chart"] = o["chart"]
        for k in ("x", "y"):
            if isinstance(o.get(k), str) and 0 < len(o[k]) <= 63:
                out[k] = o[k]
    return out


def _params(params: list) -> list[dict]:
    if len(params) > MAX_PARAMS:
        raise errors.InvalidRequest(f"a notebook can have at most {MAX_PARAMS} parameters")
    out, names = [], set()
    for p in params:
        p = p if isinstance(p, ParamIn) else ParamIn(**p)
        if p.name in names:
            raise errors.InvalidRequest(f"parameter {p.name} is defined twice")
        names.add(p.name)
        d = p.model_dump()
        if d["default"] is not None:
            _value(d, d["default"], "analytics")  # a default of the wrong type is refused when saved
        out.append(d)
    return out


def _check_cells(cells: list) -> None:
    if len(cells) > MAX_CELLS:
        raise errors.InvalidRequest(f"a notebook can have at most {MAX_CELLS} cells", limit="max_cells", max=MAX_CELLS,
                                    next_step="Split it into two notebooks.")
    total = 0
    for i, c in enumerate(cells):
        n = len(c.source.encode())
        if n > MAX_SOURCE:
            raise errors.InvalidRequest(f"cell {i + 1} is larger than {MAX_SOURCE // 1024} KB", limit="max_cell_source",
                                        max=MAX_SOURCE, next_step="Split it into several cells.")
        total += n
    if total > MAX_TOTAL_SOURCE:
        raise errors.InvalidRequest(f"a notebook's cells can hold at most {MAX_TOTAL_SOURCE // 1024 ** 2} MB in all",
                                    limit="max_notebook_source", max=MAX_TOTAL_SOURCE,
                                    next_step="Split it into two notebooks.")


def _iso(v):
    return v.isoformat() if v else None


def _cells(db, nb_id: str) -> list[StrataNotebookCell]:
    return list(db.scalars(select(StrataNotebookCell).where(StrataNotebookCell.notebook_id == nb_id)
                           .order_by(StrataNotebookCell.position, StrataNotebookCell.created_at)))


def cell_view(c: StrataNotebookCell, outputs: bool = True) -> dict:
    out = {"id": c.id, "kind": c.kind, "source": c.source, "options": c.options or {}, "position": c.position,
           "params": placeholders(c.source) if c.kind in RUNNABLE else []}
    if outputs:
        from .dataplane import json_safe

        # An output saved before NaN was kept as text can still hold one.
        out.update(output=json_safe(c.output), output_at=_iso(c.output_at), output_ms=c.output_ms,
                   output_error=c.output_error)
    return out


def _can(db, ctx, proj: Project, level: int) -> bool:
    from ..authz import effective_level

    try:
        return effective_level(db, ctx, proj.tenant_id, proj.workspace_id, proj.id)[0] >= level
    except Exception:  # noqa: BLE001 - a hint for the console only; every route checks for itself
        return False


def notebook_view(db, nb: StrataNotebook, *, cells: bool = True, ctx=None, proj: Project | None = None) -> dict:
    cs = _cells(db, nb.id)
    out = {"id": nb.id, "project_id": nb.project_id, "title": nb.title, "params": nb.params or [],
           "save_outputs": nb.save_outputs, "version": nb.version, "cell_count": len(cs),
           "kinds": sorted({c.kind for c in cs}), "created_by": nb.created_by, "updated_by": nb.updated_by,
           "created_at": _iso(nb.created_at), "updated_at": _iso(nb.updated_at)}
    if cells:
        out["cells"] = [cell_view(c) for c in cs]
    if ctx is not None and proj is not None:
        from ..authz import EDITOR

        edit = _can(db, ctx, proj, EDITOR)
        out["permissions"] = {"edit": edit, "run": True, "write_sql": edit, "analytics": edit, "teradata": edit}
    return out


def _proj(db, ctx, project_id: str, level: int, action: str) -> Project:
    """The project, if the caller holds `level` for `action` on it. Notebooks read and run against
    production data, so an identity bound to another environment is refused (TM-AI-2)."""
    from ..api.projects import _project_for
    from .dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, level, action)
    require_production_scope(db, ctx, proj, action)
    return proj


def _nb(db, proj: Project, notebook_id: str) -> StrataNotebook:
    nb = db.get(StrataNotebook, notebook_id)
    if nb is None or nb.project_id != proj.id:
        raise errors.NotFound("notebook not found", next_step="Open it from the project's Notebooks page.")
    return nb


def _count(db, proj: Project) -> int:
    return db.scalar(select(func.count()).select_from(StrataNotebook).where(StrataNotebook.project_id == proj.id))


def _room(db, proj: Project) -> None:
    if _count(db, proj) >= MAX_NOTEBOOKS:
        raise errors.InvalidRequest(f"a project can have at most {MAX_NOTEBOOKS} notebooks", limit="max_notebooks",
                                    max=MAX_NOTEBOOKS, next_step="Delete notebooks you no longer use.")


def _create(db, ctx, proj: Project, body: NotebookIn) -> StrataNotebook:
    _room(db, proj)
    _check_cells(body.cells)
    nb = StrataNotebook(tenant_id=proj.tenant_id, project_id=proj.id, title=_title(body.title),
                        params=_params(body.params), save_outputs=body.save_outputs, version=1,
                        created_by=ctx.principal_id, updated_by=ctx.principal_id)
    db.add(nb)
    db.flush()
    for i, c in enumerate(body.cells):
        db.add(StrataNotebookCell(notebook_id=nb.id, tenant_id=proj.tenant_id, project_id=proj.id, position=i,
                                  kind=c.kind, source=c.source, options=_options(c.kind, c.options)))
    db.flush()
    return nb


def _bump(db, nb: StrataNotebook, version: int, ctx) -> None:
    """Take the next version if the caller saw the current one: one conditional UPDATE, so of two
    saves from the same version exactly one wins and the other gets 409."""
    r = db.execute(update(StrataNotebook).where(StrataNotebook.id == nb.id, StrataNotebook.version == version)
                   .values(version=version + 1, updated_by=ctx.principal_id, updated_at=clock.now())
                   .execution_options(synchronize_session=False))
    if r.rowcount != 1:
        db.rollback()
        cur = db.get(StrataNotebook, nb.id)
        db.refresh(cur)
        raise errors.Conflict("this notebook was changed since you opened it (in another tab, or by someone else)",
                              current_version=cur.version, your_version=version, updated_by=cur.updated_by,
                              updated_at=_iso(cur.updated_at),
                              next_step="Reload it to see the latest version, or save yours again over it.")
    db.refresh(nb)


# ---- the API: notebooks ----------------------------------------------------------------------------

@router.get("/projects/{project_id}/notebooks")
def list_notebooks(project_id: str, db: DB, ctx: CTX):
    from ..authz import EDITOR, VIEWER

    proj = _proj(db, ctx, project_id, VIEWER, "notebook.read")
    rows = db.scalars(select(StrataNotebook).where(StrataNotebook.project_id == proj.id)
                      .order_by(StrataNotebook.updated_at.desc()))
    return {"items": [notebook_view(db, nb, cells=False) for nb in rows], "can_edit": _can(db, ctx, proj, EDITOR),
            "kinds": [{"kind": k, "name": KIND_NAMES[k]} for k in KINDS],
            "limits": {"notebooks": MAX_NOTEBOOKS, "cells": MAX_CELLS, "cell_source_bytes": MAX_SOURCE,
                       "notebook_source_bytes": MAX_TOTAL_SOURCE, "saved_rows": SAVED_ROWS,
                       "saved_bytes": SAVED_BYTES, "import_bytes": MAX_IMPORT_BYTES,
                       "runs_per_minute": RUNS_PER_MINUTE, "params": MAX_PARAMS}}


@router.post("/projects/{project_id}/notebooks", status_code=201)
def create_notebook(project_id: str, body: NotebookIn, db: DB, ctx: CTX):
    from ..authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "notebook.write")
    nb = _create(db, ctx, proj, body)
    audit(db, ctx, "notebook.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=nb.id, result="ok",
          cells=len(body.cells))
    db.commit()
    return notebook_view(db, nb, ctx=ctx, proj=proj)


@router.get("/projects/{project_id}/notebooks/{notebook_id}")
def get_notebook(project_id: str, notebook_id: str, db: DB, ctx: CTX):
    from ..authz import VIEWER

    proj = _proj(db, ctx, project_id, VIEWER, "notebook.read")
    return notebook_view(db, _nb(db, proj, notebook_id), ctx=ctx, proj=proj)


@router.put("/projects/{project_id}/notebooks/{notebook_id}")
def save_notebook(project_id: str, notebook_id: str, body: NotebookSave, db: DB, ctx: CTX):
    """Save the whole notebook (title, parameters, cells in order) made from `version`. Cells sent
    with their `id` keep their saved output unless their kind or source changed; cells left out are
    deleted. A stale `version` is refused with 409 and the current one."""
    from ..authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "notebook.write")
    nb = _nb(db, proj, notebook_id)
    title, params = _title(body.title), _params(body.params)
    _check_cells(body.cells)
    ids = [c.id for c in body.cells if c.id]
    if len(ids) != len(set(ids)):
        raise errors.InvalidRequest("a cell ID appears twice")
    _bump(db, nb, body.version, ctx)  # first: a stale save gets 409 whatever it holds
    existing = {c.id: c for c in _cells(db, nb.id)}
    unknown = [i for i in ids if i not in existing]
    if unknown:
        db.rollback()
        raise errors.InvalidRequest(f"cell {unknown[0]} isn't in this notebook",
                                    next_step="Leave out the id of cells you add.")
    nb.title, nb.params, nb.save_outputs = title, params, body.save_outputs
    keep = set(ids)
    for cid, c in existing.items():
        if cid not in keep:
            db.delete(c)
    for i, c in enumerate(body.cells):
        opts = _options(c.kind, c.options)
        row = existing.get(c.id) if c.id else None
        if row is None:
            db.add(StrataNotebookCell(notebook_id=nb.id, tenant_id=proj.tenant_id, project_id=proj.id, position=i,
                                      kind=c.kind, source=c.source, options=opts))
            continue
        if (row.kind, row.source) != (c.kind, c.source) or not nb.save_outputs:
            row.output = row.output_at = row.output_ms = row.output_error = None  # it no longer matches its source
        row.position, row.kind, row.source, row.options = i, c.kind, c.source, opts
    audit(db, ctx, "notebook.update", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=nb.id, result="ok",
          version=nb.version, cells=len(body.cells))
    db.commit()
    return notebook_view(db, nb, ctx=ctx, proj=proj)


@router.patch("/projects/{project_id}/notebooks/{notebook_id}")
def patch_notebook(project_id: str, notebook_id: str, body: NotebookPatch, db: DB, ctx: CTX):
    """Rename, or turn saved outputs on or off (off clears them), from `version`."""
    from ..authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "notebook.write")
    nb = _nb(db, proj, notebook_id)
    title = _title(body.title) if body.title is not None else None
    _bump(db, nb, body.version, ctx)
    if title is not None:
        nb.title = title
    if body.save_outputs is not None:
        nb.save_outputs = body.save_outputs
        if not body.save_outputs:
            _clear(db, nb)
    audit(db, ctx, "notebook.update", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=nb.id, result="ok",
          version=nb.version)
    db.commit()
    return notebook_view(db, nb, ctx=ctx, proj=proj)


@router.delete("/projects/{project_id}/notebooks/{notebook_id}", status_code=204)
def delete_notebook(project_id: str, notebook_id: str, db: DB, ctx: CTX):
    from ..authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "notebook.write")
    nb = _nb(db, proj, notebook_id)
    for c in _cells(db, nb.id):
        db.delete(c)
    db.delete(nb)
    audit(db, ctx, "notebook.delete", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=notebook_id,
          result="ok")
    db.commit()
    return Response(status_code=204)


@router.post("/projects/{project_id}/notebooks/{notebook_id}:duplicate", status_code=201)
def duplicate_notebook(project_id: str, notebook_id: str, db: DB, ctx: CTX, body: DuplicateIn | None = None):
    """A copy of the notebook's cells and parameters (not its saved outputs)."""
    from ..authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "notebook.write")
    src = _nb(db, proj, notebook_id)
    title = (body.title if body and body.title else f"{src.title} (copy)")[:200]
    cells = [CellIn(kind=c.kind, source=c.source, options=c.options or {}) for c in _cells(db, src.id)]
    nb = _create(db, ctx, proj, NotebookIn(title=title, params=[ParamIn(**p) for p in src.params or []], cells=cells,
                                           save_outputs=src.save_outputs))
    audit(db, ctx, "notebook.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=nb.id, result="ok",
          duplicate_of=src.id)
    db.commit()
    return notebook_view(db, nb, ctx=ctx, proj=proj)


def _clear(db, nb: StrataNotebook) -> int:
    n = 0
    for c in _cells(db, nb.id):
        if c.output is not None or c.output_error is not None or c.output_at is not None:
            c.output = c.output_at = c.output_ms = c.output_error = None
            n += 1
    return n


@router.post("/projects/{project_id}/notebooks/{notebook_id}:clear-outputs")
def clear_outputs(project_id: str, notebook_id: str, db: DB, ctx: CTX):
    """Remove every saved output (the cells stay)."""
    from ..authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "notebook.write")
    nb = _nb(db, proj, notebook_id)
    n = _clear(db, nb)
    audit(db, ctx, "notebook.clear_outputs", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=nb.id,
          result="ok", cells=n)
    db.commit()
    return notebook_view(db, nb, ctx=ctx, proj=proj)


# ---- running cells ----------------------------------------------------------------------------------

def _limit(proj: Project) -> None:
    if not _runs.take(proj.id, RUNS_PER_MINUTE, 60):
        raise errors.Throttled(f"this project's notebooks ran more than {RUNS_PER_MINUTE} cells in the last minute",
                               retry_after=30, next_step="Wait a minute and run it again.")


def _editor_for(db, ctx, proj: Project, action: str, what: str, untick: bool = True):
    """Role (and IAM) check for runs that need editor access, with a message that says why."""
    from ..authz import EDITOR, authorize

    try:
        authorize(db, ctx, action, EDITOR, tenant_id=proj.tenant_id, workspace_id=proj.workspace_id,
                  project_id=proj.id, hide=False)
    except errors.Forbidden as exc:
        if "iam_action" in exc.details:
            raise
        raise errors.Forbidden(f"{what} needs editor access to the project", scope=proj.id, policy=exc.details.get("policy"),
                               next_step=("Untick “Allow changes” to run it read-only, or ask" if untick else "Ask")
                               + " an owner for editor access.") from None


def _shape(out: dict, kind: str) -> dict:
    cols = out.get("columns")
    res = {"kind": kind, "command": out.get("command"), "rowcount": out.get("rowcount", -1)}
    if cols is not None and (cols or out.get("rows")):
        from .dataplane import json_safe

        rows = json_safe(list(out.get("rows") or []))
        res.update(columns=list(cols), types=list(out.get("types") or []), rows=rows, row_count=len(rows),
                   truncated=bool(out.get("truncated")), cells_truncated=bool(out.get("cells_truncated")))
    else:
        res.update(columns=[], types=[], rows=[], row_count=0, truncated=False, cells_truncated=False)
    return res


def _check(db, ctx, proj: Project, kind: str, writes: bool) -> None:
    """What the page a cell stands for would check, before anything runs (or is audited as run)."""
    from ..authz import VIEWER, authorize
    from ..iam.enforce import check as iam_check

    if kind == "sql" and not writes:
        authorize(db, ctx, "data.query", VIEWER, tenant_id=proj.tenant_id, workspace_id=proj.workspace_id,
                  project_id=proj.id)
    elif kind == "sql":
        _editor_for(db, ctx, proj, "notebook.run", "Running SQL that changes data")
        # Parity with the SQL editor, which runs with the project's service key: whoever may run
        # changes here could reveal that key and run them there (strata:RevealKeys).
        iam_check(db, ctx, "credentials.reveal", tenant_id=proj.tenant_id, project_id=proj.id)
    elif kind == "analytics":
        # The Analytics page's query route: editors (analytics._session checks it again).
        _editor_for(db, ctx, proj, "project.read", "Running Analytics cells", untick=writes)
    else:
        from . import teradata as TD

        _editor_for(db, ctx, proj, "project.read", "Running Teradata cells", untick=writes)
        # The organization's IAM policies decide this like the Teradata SQL page (TM-OAUTHAI-2).
        iam_check(db, ctx, "ec.teradata.statement" if writes else "ec.teradata.query", tenant_id=proj.tenant_id,
                  project_id=proj.id)
        if TD.availability(db, proj.id) != "on":
            raise errors.Conflict("no Teradata system is attached to this project's Elastic Compute",
                                  next_step="Enable Elastic Compute and connect a Teradata system on the Engines page.")


def _run_sql(request: Request, db, proj: Project, sql: str, params, writes: bool) -> dict:
    from .dataplane import MAX_ROWS, project_db_waiting, stream_result
    from .tools import _run_owner, _run_read

    pdb = project_db_waiting(request, db, proj.id)
    db.commit()  # nothing held open on the control plane's store while the SQL runs
    if writes:
        return _run_owner(pdb, lambda conn: stream_result(conn, sql, single=params is not None, max_rows=MAX_ROWS,
                                                          params=params))
    return _run_read(pdb, lambda conn: stream_result(conn, sql, single=True, max_rows=MAX_ROWS, stop_early=True,
                                                     params=params))


def _session_id(db, proj: Project, options: dict) -> str:
    sid = options.get("session_id")
    if sid:
        return sid
    s = db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.service == "analytics",
                                          Resource.kind == "session", Resource.deleted_at.is_(None))
                   .order_by(Resource.created_at.desc())).first()
    if s is None:
        raise errors.InvalidRequest("this project has no analytics session to run the cell on",
                                    next_step="Start a session on the Analytics page, then pick it in the cell.")
    return s.id


def _run_analytics(request: Request, db, ctx, proj: Project, sql: str, params, writes: bool, options: dict) -> dict:
    from ..authz import EDITOR
    from . import analytics as A
    from .datasets import views_for

    sid = _session_id(db, proj, options)
    try:
        _, res, path = A._session(request, db, ctx, proj.id, sid, EDITOR)
    except errors.Forbidden as exc:
        if "iam_action" in exc.details:
            raise
        raise errors.Forbidden("running Analytics cells needs editor access to the project, like the Analytics page",
                               scope=proj.id, next_step="Ask an owner for editor access.") from None
    cap = A.max_session_bytes(request, db, proj)
    settings = request.app.state.platform.settings
    db.commit()
    return A._run(path, "query" if writes else "read", sql, cap, datasets=views_for(settings, sql), params=params)


def _run_teradata(request: Request, db, proj: Project, sql: str, params, writes: bool) -> dict:
    from . import teradata as TD

    row, password = TD.load(db, request.app.state.platform, proj.id)
    db.commit()
    t = TD.Target(request, proj, TD.Config.of(row), password, "notebook")
    try:
        return t.run("notebook_" + ("statement" if writes else "query"), sql, read_only=not writes,
                     max_rows=TD.MAX_ROWS, params=params)
    finally:
        t.close()


def run_cell(request: Request, db, ctx, proj: Project, nb: StrataNotebook, kind: str, source: str,
             options: dict, values: dict, cell_id: str | None) -> dict:
    """Run one cell's text and return its result (not saved). Raises the run's error."""
    from ..authz import audit
    from .tools import sql_digest

    if kind == "markdown":
        raise errors.InvalidRequest("Markdown cells don't run")
    if not (source or "").strip():
        raise errors.InvalidRequest("the cell is empty", next_step="Write a query first.")
    if len(source.encode()) > MAX_SOURCE:
        raise errors.InvalidRequest(f"a cell's source is at most {MAX_SOURCE // 1024} KB")
    writes = bool(options.get("writes"))
    sql, params = bind(source, kind, nb.params or [], values)
    _check(db, ctx, proj, kind, writes)
    _limit(proj)
    digest = sql_digest(source)
    what = {k: v for k, v in digest.items() if k != "sql_excerpt" or writes}  # reads: no SQL text in the audit
    names = placeholders(source) if params is not None else []
    audit(db, ctx, "notebook.run", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=nb.id,
          result="submitted", cell_id=cell_id, kind=kind, writes=writes, params=names, **what)
    db.commit()
    t0 = time.perf_counter()
    if kind == "sql":
        out = _run_sql(request, db, proj, sql, params, writes)
    elif kind == "analytics":
        out = _run_analytics(request, db, ctx, proj, sql, params, writes, options)
    else:
        out = _run_teradata(request, db, proj, sql, params, writes)
    res = _shape(out, kind)
    res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    res["params_bound"] = len(params or [])
    return res


def saved(res: dict) -> dict:
    """A result as a notebook keeps it: SAVED_ROWS rows and SAVED_BYTES of JSON at most."""
    from .dashboards import bound

    command = res.get("command")
    command = str(command)[:64] if command is not None else None
    b = bound(res, SAVED_ROWS, SAVED_BYTES - 512)  # room for the fields added below
    b.update(command=command, rowcount=res.get("rowcount", -1), row_count=res.get("row_count", 0),
             saved_rows=len(b["rows"]), cells_truncated=bool(res.get("cells_truncated")),
             truncated=bool(b["truncated"] or res.get("truncated")))
    return b


def _store(db, ctx, proj: Project, nb_id: str, cell_id: str, kind: str, source: str, *, result: dict | None = None,
           error: str | None = None, ms: float | None = None) -> str | None:
    """Save a run's outcome with its cell when the notebook keeps outputs, the caller may edit it,
    and the cell still holds the text that ran. Returns the time saved, or None."""
    from ..authz import EDITOR

    nb = db.get(StrataNotebook, nb_id)
    c = db.get(StrataNotebookCell, cell_id) if cell_id else None
    if nb is None or c is None or c.notebook_id != nb.id or not nb.save_outputs or (c.kind, c.source) != (kind, source):
        return None
    if not _can(db, ctx, proj, EDITOR):
        return None  # a viewer's run is theirs alone: it never changes what others see
    now = clock.now()
    c.output = saved(result) if result is not None else None
    c.output_error = error[:500] if error else None
    c.output_at, c.output_ms = now, ms
    db.commit()
    return now.isoformat()


@router.post("/projects/{project_id}/notebooks/{notebook_id}/cells/{cell_id}:run")
def run_one(project_id: str, notebook_id: str, cell_id: str, request: Request, db: DB, ctx: CTX,
            body: RunIn | None = None):
    """Run a cell (its saved text, or `source` if sent). Viewers run read-only SQL; the result is
    saved with the cell when the notebook keeps outputs, an editor ran it, and it matches the
    cell's saved text."""
    from ..authz import VIEWER

    body = body or RunIn()
    proj = _proj(db, ctx, project_id, VIEWER, "notebook.run")
    nb = _nb(db, proj, notebook_id)
    c = db.get(StrataNotebookCell, cell_id)
    if c is None or c.notebook_id != nb.id:
        raise errors.NotFound("cell not found", next_step="Reload the notebook: the cell may have been deleted.")
    kind = body.kind or c.kind
    source = body.source if body.source is not None else c.source
    options = _options(kind, body.options if body.options is not None else c.options)
    nb_id = nb.id
    t0 = time.perf_counter()
    try:
        res = run_cell(request, db, ctx, proj, nb, kind, source, options, body.params, c.id)
    except errors.ControlPlaneError as exc:
        db.rollback()
        if exc.status_code not in (429, 503):  # a transient refusal isn't the cell's result
            _store(db, ctx, proj, nb_id, cell_id, kind, source, error=exc.message,
                   ms=round((time.perf_counter() - t0) * 1000, 1))
        raise
    res["cell_id"] = cell_id
    res["saved_at"] = _store(db, ctx, proj, nb_id, cell_id, kind, source, result=res, ms=res["elapsed_ms"])
    res["saved"] = res["saved_at"] is not None
    return res


@router.post("/projects/{project_id}/notebooks/{notebook_id}:run")
def run_all(project_id: str, notebook_id: str, request: Request, db: DB, ctx: CTX, body: RunAllIn | None = None):
    """Run every saved cell in order (Markdown is skipped), stopping at the first error."""
    from ..authz import VIEWER

    body = body or RunAllIn()
    proj = _proj(db, ctx, project_id, VIEWER, "notebook.run")
    nb = _nb(db, proj, notebook_id)
    items = [(c.id, c.kind, c.source, _options(c.kind, c.options)) for c in _cells(db, nb.id) if c.kind in RUNNABLE]
    nb_id, results, stopped = nb.id, [], None
    for cid, kind, source, options in items:
        t0 = time.perf_counter()
        nb = db.get(StrataNotebook, nb_id)
        try:
            res = run_cell(request, db, ctx, proj, nb, kind, source, options, body.params, cid)
        except errors.ControlPlaneError as exc:
            db.rollback()
            if exc.status_code not in (429, 503):
                _store(db, ctx, proj, nb_id, cid, kind, source, error=exc.message,
                       ms=round((time.perf_counter() - t0) * 1000, 1))
            results.append({"cell_id": cid, "ok": False, "error": {"message": exc.message, "code": exc.code,
                                                                     "status": exc.status_code,
                                                                     "next_step": exc.next_step}})
            stopped = cid
            break
        res["cell_id"] = cid
        res["saved_at"] = _store(db, ctx, proj, nb_id, cid, kind, source, result=res, ms=res["elapsed_ms"])
        res["saved"] = res["saved_at"] is not None
        results.append({"cell_id": cid, "ok": True, "result": res})
    return {"results": results, "stopped_at": stopped, "ran": sum(1 for r in results if r["ok"]),
            "cells": len(items)}


# ---- export and import -----------------------------------------------------------------------------

def _lines(text: str) -> list[str]:
    """nbformat's multi-line string: a list of lines, each but the last ending in a newline."""
    return text.splitlines(keepends=True)


def to_ipynb(db, nb: StrataNotebook) -> dict:
    """nbformat 4: Markdown cells as markdown, the others as code cells tagged with `strata_kind`.
    No outputs: results stay in Strata."""
    cells = []
    for c in _cells(db, nb.id):
        base = {"id": c.id, "metadata": {}, "source": _lines(c.source)}
        if c.kind == "markdown":
            cells.append({"cell_type": "markdown", **base})
            continue
        meta = {"strata_kind": c.kind}
        opts = {k: v for k, v in (c.options or {}).items() if k in ("writes", "chart", "x", "y")}
        if opts:
            meta["strata_options"] = opts
        cells.append({"cell_type": "code", **base, "metadata": meta, "execution_count": None, "outputs": []})
    return {"nbformat": 4, "nbformat_minor": 5, "cells": cells,
            "metadata": {"kernelspec": {"name": "strata-sql", "display_name": "Strata SQL", "language": "sql"},
                         "language_info": {"name": "sql"},
                         "strata": {"title": nb.title, "params": nb.params or [], "notebook_id": nb.id}}}


def to_sql(db, nb: StrataNotebook) -> str:
    """The notebook's SQL as one script: each cell's kind as a comment, Markdown as comments."""
    # Every line of the title is commented: a title saved before _title folded line breaks could
    # otherwise end the comment and run as SQL (TM-NB-7).
    out = ["-- " + line for line in (nb.title or "").splitlines() or [""]]
    out += ["-- Exported from a Strata notebook. Cells run one statement each, in order; "
           "Markdown is in comments."]
    if nb.params:
        out.append("-- Parameters (bound as query parameters in Strata; replace them to run this elsewhere):")
        out += [f"--   {{{{{p['name']}}}}} ({p.get('type') or 'text'})"
                + (f", default {json.dumps(p['default'])}" if p.get("default") is not None else "") for p in nb.params]
    for i, c in enumerate(_cells(db, nb.id), 1):
        out.append("")
        if c.kind == "markdown":
            out.append(f"-- [{i}] Markdown")
            out += ["-- " + line if line else "--" for line in c.source.splitlines()]
            continue
        out.append(f"-- [{i}] {KIND_NAMES[c.kind]}" + (" (allows changes)" if (c.options or {}).get("writes") else ""))
        body = c.source.rstrip()
        if body and "--" in body.splitlines()[-1]:
            # The last line may end in a line comment, which would swallow a ';' on it: the
            # terminator goes on a line of its own (an extra empty statement runs as nothing).
            body += "\n;"
        elif body and not body.endswith(";"):
            body += ";"
        out.append(body)
    return "\n".join(out) + "\n"


def _filename(title: str, ext: str) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", title).strip("-.")[:80] or "notebook"
    return f"{base}.{ext}"


@router.get("/projects/{project_id}/notebooks/{notebook_id}/export")
def export_notebook(project_id: str, notebook_id: str, db: DB, ctx: CTX, format: Literal["ipynb", "sql"] = "ipynb"):
    from ..authz import VIEWER, audit

    proj = _proj(db, ctx, project_id, VIEWER, "notebook.read")
    nb = _nb(db, proj, notebook_id)
    audit(db, ctx, "notebook.export", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=nb.id, result="ok",
          format=format)
    db.commit()
    if format == "sql":
        body, kind = to_sql(db, nb), "application/sql; charset=utf-8"
    else:
        body, kind = json.dumps(to_ipynb(db, nb), indent=1, ensure_ascii=False) + "\n", "application/x-ipynb+json"
    return Response(body.encode(), media_type=kind,
                    headers={"Content-Disposition": f'attachment; filename="{_filename(nb.title, format)}"',
                             "X-Content-Type-Options": "nosniff"})


def _text(v, what: str) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return "".join(v)
    raise errors.InvalidRequest(f"{what} must be a string or a list of strings")


def parse_ipynb(raw: bytes, title: str | None = None) -> tuple[NotebookIn, dict]:
    """A notebook from an .ipynb file's bytes, checked: at most MAX_IMPORT_BYTES, JSON, nbformat 4,
    cells of known types. Markdown cells stay Markdown; code cells tagged `strata_kind` keep their
    kind, untagged ones in a SQL notebook are SQL, and code in another language becomes a Markdown
    code block (never run). Raw and unknown cells and every output are ignored. Nothing runs."""
    if len(raw) > MAX_IMPORT_BYTES:
        raise errors.PayloadTooLarge(f"a notebook to import is at most {MAX_IMPORT_BYTES // 1024 ** 2} MB",
                                     limit="import_bytes", max=MAX_IMPORT_BYTES)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise errors.InvalidRequest("that isn't an .ipynb file (it isn't valid JSON)",
                                    next_step="Export the notebook from Jupyter or Strata as .ipynb.") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("cells"), list):
        raise errors.InvalidRequest("that isn't an .ipynb file (no list of cells)")
    if doc.get("nbformat") != 4:
        raise errors.InvalidRequest("only nbformat 4 notebooks can be imported",
                                    next_step="Open it in Jupyter and save it again (nbformat 4).")
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    strata = meta.get("strata") if isinstance(meta.get("strata"), dict) else {}
    lang = ""
    for k in ("kernelspec", "language_info"):
        v = meta.get(k)
        if isinstance(v, dict):
            lang = lang or str(v.get("language") or (v.get("name") if k == "language_info" else "") or "").lower()
    sql_notebook = lang == "sql" or bool(strata)
    cells, stats = [], {"imported": 0, "ignored": 0, "converted": 0}
    for i, c in enumerate(doc["cells"]):
        if not isinstance(c, dict) or not isinstance(c.get("cell_type"), str):
            raise errors.InvalidRequest(f"cell {i + 1} isn't a notebook cell")
        t = c["cell_type"]
        if t not in ("markdown", "code"):
            stats["ignored"] += 1  # raw cells and anything newer
            continue
        source = _text(c.get("source", ""), f"cell {i + 1}'s source")
        cm = c.get("metadata") if isinstance(c.get("metadata"), dict) else {}
        if t == "markdown":
            cells.append(CellIn(kind="markdown", source=source))
        elif cm.get("strata_kind") in RUNNABLE:
            opts = cm.get("strata_options") if isinstance(cm.get("strata_options"), dict) else {}
            cells.append(CellIn(kind=cm["strata_kind"], source=source, options=_options(cm["strata_kind"], opts)))
        elif sql_notebook:
            cells.append(CellIn(kind="sql", source=source))
        else:
            fence = "~~~~" if "```" in source else "```"
            cells.append(CellIn(kind="markdown", source=f"{fence}{lang or ''}\n{source}\n{fence}"))
            stats["converted"] += 1
        stats["imported"] += 1
    _check_cells(cells)
    params = strata.get("params") if isinstance(strata.get("params"), list) else []
    try:
        params = [ParamIn(**p) for p in params if isinstance(p, dict)]
    except Exception:  # noqa: BLE001 - pydantic's ValidationError: a malformed definition
        raise errors.InvalidRequest("the notebook's parameters aren't valid",
                                    next_step="Each needs a name (letters, digits, _), a type and an optional default.") from None
    name = title or (strata.get("title") if isinstance(strata.get("title"), str) else None) or "Imported notebook"
    return NotebookIn(title=_title(name)[:200], params=params, cells=cells), stats


@router.post("/projects/{project_id}/notebooks:import", status_code=201)
async def import_notebook(project_id: str, request: Request, db: DB, ctx: CTX, title: str | None = None):
    """Create a notebook from an .ipynb file sent as the request body (at most 2 MB). Nothing in it
    runs on import."""
    from ..authz import EDITOR, audit

    proj = _proj(db, ctx, project_id, EDITOR, "notebook.write")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_IMPORT_BYTES:
        raise errors.PayloadTooLarge(f"a notebook to import is at most {MAX_IMPORT_BYTES // 1024 ** 2} MB",
                                     limit="import_bytes", max=MAX_IMPORT_BYTES)
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_IMPORT_BYTES:
            raise errors.PayloadTooLarge(f"a notebook to import is at most {MAX_IMPORT_BYTES // 1024 ** 2} MB",
                                         limit="import_bytes", max=MAX_IMPORT_BYTES)
    if title is not None and not title.strip():
        title = None
    body, stats = parse_ipynb(bytes(raw), title[:200] if title else None)
    nb = _create(db, ctx, proj, body)
    audit(db, ctx, "notebook.import", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=nb.id, result="ok",
          **stats)
    db.commit()
    return {**notebook_view(db, nb, ctx=ctx, proj=proj), "import": stats}


# ---- the assistant's and MCP's read-only tools -------------------------------------------------------

TOOLS = [
    ("list_notebooks", "List the project's notebooks: ID, title, number of cells and their kinds, last change.", {}, []),
    ("get_notebook", "One notebook's parameters and cells (kind and text, in order), without saved results.",
     {"notebook_id": {"type": "string", "description": "From list_notebooks."}}, ["notebook_id"]),
]
TOOL_NAMES = frozenset(t[0] for t in TOOLS)


def call_tool(db, proj: Project, name: str, args: dict) -> dict:
    """The read-only tools: definitions only, never saved outputs (they may hold query results)."""
    if name == "list_notebooks":
        rows = db.scalars(select(StrataNotebook).where(StrataNotebook.project_id == proj.id)
                          .order_by(StrataNotebook.updated_at.desc()).limit(MAX_NOTEBOOKS))
        return {"notebooks": [{k: v for k, v in notebook_view(db, nb, cells=False).items()
                               if k in ("id", "title", "cell_count", "kinds", "updated_at")} for nb in rows]}
    nb = _nb(db, proj, str(args.get("notebook_id") or ""))
    v = notebook_view(db, nb, cells=False)
    return {"id": nb.id, "title": nb.title, "params": v["params"], "updated_at": v["updated_at"],
            "cells": [cell_view(c, outputs=False) for c in _cells(db, nb.id)]}


def purge(db, proj: Project) -> None:
    """A deleted project's notebooks (and their saved outputs) go with it."""
    for c in db.scalars(select(StrataNotebookCell).where(StrataNotebookCell.project_id == proj.id)):
        db.delete(c)
    for nb in db.scalars(select(StrataNotebook).where(StrataNotebook.project_id == proj.id)):
        db.delete(nb)
