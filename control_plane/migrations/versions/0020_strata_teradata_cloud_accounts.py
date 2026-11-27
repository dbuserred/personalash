"""strata teradata cloud accounts: a project's ClearScape Analytics Experience API token (by reference
to the secret store) and its auto-start setting

Revision ID: 0020
Revises: 0017 (for now: 0018 and 0019 are being added on other branches; when they land, this
             revises 0019)
Create Date: 2026-11-27 10:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0020'
down_revision: Union[str, Sequence[str], None] = '0017'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_teradata_cloud_accounts',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('provider', sa.String(length=32), nullable=False),
    sa.Column('secret_ref', sa.String(length=200), nullable=False),
    sa.Column('auto_start', sa.Boolean(), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('status_detail', sa.String(length=300), nullable=True),
    sa.Column('verified_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_teradata_cloud_accounts', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_teradata_cloud_accounts_tenant_id'), ['tenant_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('strata_teradata_cloud_accounts', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_teradata_cloud_accounts_tenant_id'))

    op.drop_table('strata_teradata_cloud_accounts')
