"""The project's default database: the `main` branch of the `main` database and its `main-rw`
endpoint, the ones `project.create` makes.

Names are unique per parent only, so a customer can make their own `main` branch under another
database or their own `main-rw` endpoint on another branch; looked up by name alone, either could
stand in for the default (the dashboard's SQL, the project API, wake-ups, pipelines). Every lookup
of the default goes through here.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import aliased

from .models import Resource


def main_branch_ids(project_id):
    """A subquery: the id of the project's main branch under its main database."""
    br, dbr = aliased(Resource), aliased(Resource)
    return (select(br.id).join(dbr, dbr.id == br.parent_id)
            .where(br.project_id == project_id, br.service == "mercury", br.kind == "branch", br.name == "main",
                   br.deleted_at.is_(None), dbr.kind == "database", dbr.name == "main", dbr.deleted_at.is_(None)))


def main_branch(db, project_id) -> Resource | None:
    return db.scalars(select(Resource).where(Resource.id.in_(main_branch_ids(project_id)))).first()


def main_endpoint(db, project_id) -> Resource | None:
    """The main branch's read-write endpoint, `main-rw`, or None."""
    return db.scalars(select(Resource).where(
        Resource.project_id == project_id, Resource.service == "mercury", Resource.kind == "endpoint",
        Resource.name == "main-rw", Resource.deleted_at.is_(None),
        Resource.parent_id.in_(main_branch_ids(project_id)))).first()
