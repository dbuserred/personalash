"""strata functions: a project's AWS Lambda functions (strata_functions), and whether a project's
AWS connection's CloudFormation template makes the Functions resources

Revision ID: 0025
Revises: 0022 (for now: 0023 and 0024 are other branches' migrations; once they are merged, this
         revises 0024)
Create Date: 2026-11-27 20:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0025'
down_revision: Union[str, Sequence[str], None] = '0022'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_functions',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=40), nullable=False),
    sa.Column('aws_name', sa.String(length=64), nullable=False),
    sa.Column('runtime', sa.String(length=16), nullable=False),
    sa.Column('template', sa.String(length=16), nullable=False),
    sa.Column('handler', sa.String(length=64), nullable=False),
    sa.Column('source', sa.Text(), nullable=False),
    sa.Column('code_sha256', sa.String(length=64), nullable=False),
    sa.Column('region', sa.String(length=32), nullable=False),
    sa.Column('memory_mb', sa.Integer(), nullable=False),
    sa.Column('timeout_s', sa.Integer(), nullable=False),
    sa.Column('env_secret_ref', sa.String(length=200), nullable=True),
    sa.Column('env_names', sa.JSON(), nullable=False),
    sa.Column('service_role', sa.Boolean(), nullable=False),
    sa.Column('url_auth', sa.String(length=16), nullable=True),
    sa.Column('url', sa.String(length=300), nullable=True),
    sa.Column('url_auth_live', sa.String(length=16), nullable=True),
    sa.Column('schedule', sa.String(length=100), nullable=True),
    sa.Column('schedule_rule_arn', sa.String(length=300), nullable=True),
    sa.Column('arn', sa.String(length=300), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('status_detail', sa.String(length=500), nullable=True),
    sa.Column('generation', sa.Integer(), nullable=False),
    sa.Column('deployed_sha256', sa.String(length=64), nullable=True),
    sa.Column('last_operation_id', sa.String(length=32), nullable=True),
    sa.Column('last_invoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'name', name='uq_strata_function')
    )
    with op.batch_alter_table('strata_functions', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_functions_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_functions_tenant_id'), ['tenant_id'], unique=False)

    with op.batch_alter_table('strata_aws_connections', schema=None) as batch_op:
        batch_op.add_column(sa.Column('functions', sa.Boolean(), nullable=False, server_default=sa.false()))
    with op.batch_alter_table('strata_aws_connections', schema=None) as batch_op:
        batch_op.alter_column('functions', server_default=None)


def downgrade() -> None:
    with op.batch_alter_table('strata_aws_connections', schema=None) as batch_op:
        batch_op.drop_column('functions')
    with op.batch_alter_table('strata_functions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_functions_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_functions_project_id'))

    op.drop_table('strata_functions')
