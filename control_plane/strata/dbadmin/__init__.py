"""The Database pages, like Supabase's: a project's schema, managed from the dashboard.

  routes.py        /strata/v1/projects/{id}/dbadmin/*: the API behind the pages
  catalog.py       the catalog reads (bounded; read-only role, or the owner READ ONLY)
  sqlbuild.py      identifiers, literals, type names and expressions, validated and quoted
  ddl.py           the DDL each form produces
  publications.py  publications for logical replication: an internal API Pipelines reuses
  roles.py         custom NOLOGIN roles for role-based row-level security
  settings.py      the timeouts and work_mem a project may change, within its plan's caps
  history.py       the Migrations page: strata.migrations, strata.schema_migrations and the audit

Pages: Schema Visualizer, Tables (the Table editor), Functions, Triggers, Enumerated Types,
Extensions, Indexes, Publications, Policies, Roles, Settings, Pipelines, Backups, Migrations
(static/database.js). Threat-model rows TM-DBADMIN-* in docs/threat-model.md; tests in
tests/test_strata_dbadmin.py.
"""
from .routes import router

__all__ = ["router"]
