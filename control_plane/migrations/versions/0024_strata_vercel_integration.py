"""strata vercel integration: installations of the Vercel integration per organization (the access
token by reference to the secret store), links from a Strata project to Vercel projects with the
environment variables Strata created there, install round trips in flight, and webhook events seen

Revision ID: 0024
Revises: 0022
Create Date: 2026-11-27 20:00:00.000000

Revises 0022 for now: 0023 (team invitations) is being written alongside this one. Whichever merges
second sets its down_revision to the other's, so there is one head.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa



revision: str = '0024'
down_revision: Union[str, Sequence[str], None] = '0022'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_vercel_states',
    sa.Column('state_hash', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('account_id', sa.String(length=32), nullable=False),
    sa.Column('principal_id', sa.String(length=32), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('consumed_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('state_hash')
    )
    op.create_table('strata_vercel_installations',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('configuration_id', sa.String(length=64), nullable=False),
    sa.Column('team_id', sa.String(length=64), nullable=True),
    sa.Column('user_id', sa.String(length=64), nullable=True),
    sa.Column('team_name', sa.String(length=200), nullable=True),
    sa.Column('team_slug', sa.String(length=100), nullable=True),
    sa.Column('secret_ref', sa.String(length=200), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('installed_by', sa.String(length=32), nullable=True),
    sa.Column('account_id', sa.String(length=32), nullable=True),
    sa.Column('removed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('configuration_id')
    )
    with op.batch_alter_table('strata_vercel_installations', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_vercel_installations_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_vercel_links',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('installation_id', sa.String(length=32), nullable=False),
    sa.Column('vercel_project_id', sa.String(length=64), nullable=False),
    sa.Column('vercel_project_name', sa.String(length=200), nullable=True),
    sa.Column('git_branch', sa.String(length=200), nullable=False),
    sa.Column('strata_branch', sa.String(length=63), nullable=True),
    sa.Column('targets', sa.JSON(), nullable=False),
    sa.Column('options', sa.JSON(), nullable=False),
    sa.Column('env', sa.JSON(), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('last_error', sa.String(length=500), nullable=True),
    sa.Column('fingerprint', sa.String(length=64), nullable=True),
    sa.Column('synced_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('operation_id', sa.String(length=32), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('installation_id', 'vercel_project_id', 'git_branch', name='uq_strata_vercel_link')
    )
    with op.batch_alter_table('strata_vercel_links', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_vercel_links_installation_id'), ['installation_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_vercel_links_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_vercel_links_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_vercel_links_vercel_project_id'), ['vercel_project_id'],
                              unique=False)

    op.create_table('strata_vercel_deliveries',
    sa.Column('event_id', sa.String(length=64), nullable=False),
    sa.Column('type', sa.String(length=64), nullable=False),
    sa.Column('configuration_id', sa.String(length=64), nullable=True),
    sa.Column('outcome', sa.String(length=200), nullable=False),
    sa.Column('received_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('event_id')
    )
    with op.batch_alter_table('strata_vercel_deliveries', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_vercel_deliveries_received_at'), ['received_at'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('strata_vercel_deliveries', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_vercel_deliveries_received_at'))
    op.drop_table('strata_vercel_deliveries')
    with op.batch_alter_table('strata_vercel_links', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_vercel_links_vercel_project_id'))
        batch_op.drop_index(batch_op.f('ix_strata_vercel_links_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_vercel_links_project_id'))
        batch_op.drop_index(batch_op.f('ix_strata_vercel_links_installation_id'))
    op.drop_table('strata_vercel_links')
    with op.batch_alter_table('strata_vercel_installations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_vercel_installations_tenant_id'))
    op.drop_table('strata_vercel_installations')
    op.drop_table('strata_vercel_states')
