"""strata postgres endpoint, pipelines and fivetran: a project's direct Postgres connection (login
role, IP allow-list, connection limit), its pipelines and their runs, and its Fivetran account

Revision ID: 0027
Revises: 0022
Create Date: 2026-11-27 20:00:00.000000

0027 revises 0022 for now: other branches add 0023-0026 and 0028. When they are merged, set
down_revision to the newest of 0023-0026 (one head: tests/test_migrations.py checks it).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0027'
down_revision: Union[str, Sequence[str], None] = '0022'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _ts():
    return [sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False)]


def upgrade() -> None:
    op.create_table('strata_pg_endpoints',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('login_role', sa.String(length=63), nullable=False),
    sa.Column('database', sa.String(length=63), nullable=False),
    sa.Column('cidrs', sa.JSON(), nullable=False),
    sa.Column('presets', sa.JSON(), nullable=False),
    sa.Column('conn_limit', sa.Integer(), nullable=False),
    sa.Column('reveal_ref', sa.String(length=200), nullable=True),
    sa.Column('password_set_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('revealed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('status_detail', sa.String(length=300), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    *_ts(),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_pg_endpoints', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_pg_endpoints_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_pipelines',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('destination_kind', sa.String(length=16), nullable=False),
    sa.Column('destination', sa.JSON(), nullable=False),
    sa.Column('tables', sa.JSON(), nullable=False),
    sa.Column('mode', sa.String(length=16), nullable=False),
    sa.Column('schedule', sa.String(length=16), nullable=False),
    sa.Column('state', sa.String(length=16), nullable=False),
    sa.Column('next_run_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('lease_owner', sa.String(length=64), nullable=True),
    sa.Column('lease_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('cursors', sa.JSON(), nullable=False),
    sa.Column('last_run_id', sa.String(length=32), nullable=True),
    sa.Column('last_status', sa.String(length=16), nullable=True),
    sa.Column('last_run_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_note', sa.String(length=300), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    *_ts(),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_pipelines', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_pipelines_next_run_at'), ['next_run_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_pipelines_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_pipelines_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_pipeline_runs',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('pipeline_id', sa.String(length=32), nullable=False),
    sa.Column('operation_id', sa.String(length=32), nullable=True),
    sa.Column('trigger', sa.String(length=16), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('rows', sa.BigInteger(), nullable=False),
    sa.Column('bytes', sa.BigInteger(), nullable=False),
    sa.Column('progress', sa.JSON(), nullable=False),
    sa.Column('error', sa.String(length=500), nullable=True),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    *_ts(),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_pipeline_runs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_pipeline_runs_pipeline_id'), ['pipeline_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_pipeline_runs_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_pipeline_runs_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_fivetran',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('api_key_hint', sa.String(length=16), nullable=False),
    sa.Column('secret_ref', sa.String(length=200), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('status_detail', sa.String(length=300), nullable=True),
    sa.Column('checked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('destination', sa.JSON(), nullable=False),
    sa.Column('source', sa.JSON(), nullable=False),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    *_ts(),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_fivetran', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_fivetran_tenant_id'), ['tenant_id'], unique=False)


def downgrade() -> None:
    for table, cols in (('strata_fivetran', ['tenant_id']),
                        ('strata_pipeline_runs', ['tenant_id', 'project_id', 'pipeline_id']),
                        ('strata_pipelines', ['tenant_id', 'project_id', 'next_run_at']),
                        ('strata_pg_endpoints', ['tenant_id'])):
        with op.batch_alter_table(table, schema=None) as batch_op:
            for c in cols:
                batch_op.drop_index(batch_op.f(f'ix_{table}_{c}'))
        op.drop_table(table)
