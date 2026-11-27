"""strata terminal and aws integration: terminal scripts, script variables and command history; a
project's AWS connection (a role in the customer's account, assumed with a per-project ExternalId) and
the AWS resources linked to it by ARN

Revision ID: 0017
Revises: 0016
Create Date: 2026-11-26 22:45:22.942930
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0017'
down_revision: Union[str, Sequence[str], None] = '0016'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_aws_connections',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('external_id', sa.String(length=64), nullable=False),
    sa.Column('role_arn', sa.String(length=200), nullable=True),
    sa.Column('account_id', sa.String(length=12), nullable=True),
    sa.Column('partition', sa.String(length=16), nullable=False),
    sa.Column('regions', sa.JSON(), nullable=False),
    sa.Column('default_region', sa.String(length=32), nullable=False),
    sa.Column('preset', sa.String(length=16), nullable=False),
    sa.Column('custom_policy', sa.Text(), nullable=True),
    sa.Column('session_policy', sa.Text(), nullable=True),
    sa.Column('widened', sa.Boolean(), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('status_detail', sa.String(length=300), nullable=True),
    sa.Column('verified_role_arn', sa.String(length=200), nullable=True),
    sa.Column('verified_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id'),
    sa.UniqueConstraint('external_id')
    )
    with op.batch_alter_table('strata_aws_connections', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_aws_connections_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_aws_resources',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('arn', sa.String(length=300), nullable=False),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('name', sa.String(length=255), nullable=False),
    sa.Column('region', sa.String(length=32), nullable=True),
    sa.Column('label', sa.String(length=100), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'arn', name='uq_strata_aws_resource')
    )
    with op.batch_alter_table('strata_aws_resources', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_aws_resources_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_aws_resources_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_terminal_history',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('principal_id', sa.String(length=32), nullable=False),
    sa.Column('command', sa.String(length=2000), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_terminal_history', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_terminal_history_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index('ix_strata_terminal_history_who', ['principal_id', 'project_id', 'id'], unique=False)

    op.create_table('strata_terminal_scripts',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('body', sa.Text(), nullable=False),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('updated_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'name', name='uq_strata_terminal_script')
    )
    with op.batch_alter_table('strata_terminal_scripts', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_terminal_scripts_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_terminal_scripts_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_terminal_variables',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('value', sa.String(length=1000), nullable=False),
    sa.Column('updated_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'name', name='uq_strata_terminal_variable')
    )
    with op.batch_alter_table('strata_terminal_variables', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_terminal_variables_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_terminal_variables_tenant_id'), ['tenant_id'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('strata_terminal_variables', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_terminal_variables_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_terminal_variables_project_id'))

    op.drop_table('strata_terminal_variables')
    with op.batch_alter_table('strata_terminal_scripts', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_terminal_scripts_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_terminal_scripts_project_id'))

    op.drop_table('strata_terminal_scripts')
    with op.batch_alter_table('strata_terminal_history', schema=None) as batch_op:
        batch_op.drop_index('ix_strata_terminal_history_who')
        batch_op.drop_index(batch_op.f('ix_strata_terminal_history_tenant_id'))

    op.drop_table('strata_terminal_history')
    with op.batch_alter_table('strata_aws_resources', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_aws_resources_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_aws_resources_project_id'))

    op.drop_table('strata_aws_resources')
    with op.batch_alter_table('strata_aws_connections', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_aws_connections_tenant_id'))

    op.drop_table('strata_aws_connections')
