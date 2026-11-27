"""strata dbt: a project's dbt setup (source, schemas, run lease), its jobs and runs, and its dbt
Cloud account (service token by reference to the secret store)

Numbered 0028 and revising 0022 for now: 0023-0027 are being added by other work in flight; when
they land, this revision's down_revision moves to the newest of them (one head).

Revision ID: 0028
Revises: 0022
Create Date: 2026-11-27 03:24:27.370486
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0028'
down_revision: Union[str, Sequence[str], None] = '0022'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_dbt_cloud',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('host', sa.String(length=200), nullable=False),
    sa.Column('account_id', sa.String(length=20), nullable=False),
    sa.Column('secret_ref', sa.String(length=200), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('status_detail', sa.String(length=300), nullable=True),
    sa.Column('checked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_dbt_cloud', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_dbt_cloud_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_dbt_jobs',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('commands', sa.JSON(), nullable=False),
    sa.Column('schedule', sa.String(length=100), nullable=False),
    sa.Column('target_schema', sa.String(length=63), nullable=True),
    sa.Column('next_run_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_run_id', sa.String(length=32), nullable=True),
    sa.Column('last_status', sa.String(length=16), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'name', name='uq_strata_dbt_job_name')
    )
    with op.batch_alter_table('strata_dbt_jobs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_dbt_jobs_next_run_at'), ['next_run_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_dbt_jobs_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_dbt_jobs_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_dbt_projects',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('source', sa.String(length=16), nullable=False),
    sa.Column('directory', sa.String(length=200), nullable=False),
    sa.Column('target_schema', sa.String(length=63), nullable=False),
    sa.Column('source_schemas', sa.JSON(), nullable=False),
    sa.Column('threads', sa.Integer(), nullable=False),
    sa.Column('pr_builds', sa.Boolean(), nullable=False),
    sa.Column('pr_forks', sa.Boolean(), nullable=False),
    sa.Column('archive', sa.LargeBinary(), nullable=True),
    sa.Column('archive_sha256', sa.String(length=64), nullable=True),
    sa.Column('archive_name', sa.String(length=200), nullable=True),
    sa.Column('lease_owner', sa.String(length=64), nullable=True),
    sa.Column('lease_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_dbt_projects', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_dbt_projects_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_dbt_runs',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('job_id', sa.String(length=32), nullable=True),
    sa.Column('trigger', sa.String(length=16), nullable=False),
    sa.Column('commands', sa.JSON(), nullable=False),
    sa.Column('target', sa.String(length=63), nullable=False),
    sa.Column('target_schema', sa.String(length=63), nullable=False),
    sa.Column('pr_number', sa.Integer(), nullable=True),
    sa.Column('head_sha', sa.String(length=64), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('summary', sa.String(length=500), nullable=True),
    sa.Column('log', sa.Text(), nullable=True),
    sa.Column('results', sa.JSON(), nullable=False),
    sa.Column('lineage', sa.JSON(), nullable=False),
    sa.Column('details', sa.JSON(), nullable=False),
    sa.Column('operation_id', sa.String(length=32), nullable=True),
    sa.Column('check_run_id', sa.String(length=32), nullable=True),
    sa.Column('requested_by', sa.String(length=32), nullable=True),
    sa.Column('lease_owner', sa.String(length=64), nullable=True),
    sa.Column('lease_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_dbt_runs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_dbt_runs_job_id'), ['job_id'], unique=False)
        batch_op.create_index('ix_strata_dbt_runs_project_created', ['project_id', 'created_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_dbt_runs_tenant_id'), ['tenant_id'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('strata_dbt_runs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_dbt_runs_tenant_id'))
        batch_op.drop_index('ix_strata_dbt_runs_project_created')
        batch_op.drop_index(batch_op.f('ix_strata_dbt_runs_job_id'))

    op.drop_table('strata_dbt_runs')
    with op.batch_alter_table('strata_dbt_projects', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_dbt_projects_tenant_id'))

    op.drop_table('strata_dbt_projects')
    with op.batch_alter_table('strata_dbt_jobs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_dbt_jobs_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_dbt_jobs_project_id'))
        batch_op.drop_index(batch_op.f('ix_strata_dbt_jobs_next_run_at'))

    op.drop_table('strata_dbt_jobs')
    with op.batch_alter_table('strata_dbt_cloud', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_dbt_cloud_tenant_id'))

    op.drop_table('strata_dbt_cloud')
