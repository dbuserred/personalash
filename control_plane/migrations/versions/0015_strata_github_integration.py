"""strata github integration: sign in with GitHub, a project's repository (GitHub App), webhook
deliveries, preview branches per pull request and their runs

Revision ID: 0015
Revises: 0013 (temporarily: on merge this revises 0014, the MFA migration)
Create Date: 2026-11-26 21:17:03.004116
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0015'
down_revision: Union[str, Sequence[str], None] = '0013'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_github_connections',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('installation_id', sa.String(length=32), nullable=False),
    sa.Column('account_login', sa.String(length=100), nullable=True),
    sa.Column('repository_id', sa.String(length=32), nullable=True),
    sa.Column('repository', sa.String(length=200), nullable=True),
    sa.Column('directory', sa.String(length=200), nullable=False),
    sa.Column('production_branch', sa.String(length=200), nullable=False),
    sa.Column('allow_forks', sa.Boolean(), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('authorized_repos', sa.JSON(), nullable=False),
    sa.Column('connected_by', sa.String(length=32), nullable=True),
    sa.Column('github_login', sa.String(length=100), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id')
    )
    with op.batch_alter_table('strata_github_connections', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_github_connections_installation_id'), ['installation_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_github_connections_repository_id'), ['repository_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_github_connections_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_github_deliveries',
    sa.Column('delivery_id', sa.String(length=64), nullable=False),
    sa.Column('event', sa.String(length=40), nullable=False),
    sa.Column('installation_id', sa.String(length=32), nullable=True),
    sa.Column('project_id', sa.String(length=32), nullable=True),
    sa.Column('outcome', sa.String(length=200), nullable=False),
    sa.Column('received_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('delivery_id')
    )
    with op.batch_alter_table('strata_github_deliveries', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_github_deliveries_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_github_deliveries_received_at'), ['received_at'], unique=False)

    op.create_table('strata_github_identities',
    sa.Column('github_user_id', sa.String(length=32), nullable=False),
    sa.Column('account_id', sa.String(length=32), nullable=False),
    sa.Column('login', sa.String(length=100), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('github_user_id'),
    sa.UniqueConstraint('account_id')
    )
    op.create_table('strata_github_pulls',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('connection_id', sa.String(length=32), nullable=False),
    sa.Column('number', sa.Integer(), nullable=False),
    sa.Column('title', sa.String(length=300), nullable=True),
    sa.Column('url', sa.String(length=500), nullable=True),
    sa.Column('state', sa.String(length=16), nullable=False),
    sa.Column('head_sha', sa.String(length=64), nullable=True),
    sa.Column('branch_name', sa.String(length=63), nullable=False),
    sa.Column('comment_id', sa.String(length=32), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('connection_id', 'number', name='uq_strata_github_pull')
    )
    with op.batch_alter_table('strata_github_pulls', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_github_pulls_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_github_pulls_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_github_runs',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('connection_id', sa.String(length=32), nullable=False),
    sa.Column('delivery_id', sa.String(length=64), nullable=True),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('pr_number', sa.Integer(), nullable=True),
    sa.Column('ref', sa.String(length=200), nullable=True),
    sa.Column('head_sha', sa.String(length=64), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('summary', sa.String(length=500), nullable=True),
    sa.Column('details', sa.JSON(), nullable=False),
    sa.Column('check_run_id', sa.String(length=32), nullable=True),
    sa.Column('operation_id', sa.String(length=32), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_github_runs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_github_runs_connection_id'), ['connection_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_github_runs_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_github_runs_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_github_states',
    sa.Column('state_hash', sa.String(length=64), nullable=False),
    sa.Column('purpose', sa.String(length=16), nullable=False),
    sa.Column('account_id', sa.String(length=32), nullable=False),
    sa.Column('principal_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('installation_id', sa.String(length=32), nullable=True),
    sa.Column('code_verifier', sa.String(length=128), nullable=False),
    sa.Column('redirect_uri', sa.String(length=500), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('consumed_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('state_hash')
    )


def downgrade() -> None:
    op.drop_table('strata_github_states')
    with op.batch_alter_table('strata_github_runs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_github_runs_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_github_runs_project_id'))
        batch_op.drop_index(batch_op.f('ix_strata_github_runs_connection_id'))

    op.drop_table('strata_github_runs')
    with op.batch_alter_table('strata_github_pulls', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_github_pulls_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_github_pulls_project_id'))

    op.drop_table('strata_github_pulls')
    op.drop_table('strata_github_identities')
    with op.batch_alter_table('strata_github_deliveries', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_github_deliveries_received_at'))
        batch_op.drop_index(batch_op.f('ix_strata_github_deliveries_project_id'))

    op.drop_table('strata_github_deliveries')
    with op.batch_alter_table('strata_github_connections', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_github_connections_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_github_connections_repository_id'))
        batch_op.drop_index(batch_op.f('ix_strata_github_connections_installation_id'))

    op.drop_table('strata_github_connections')
