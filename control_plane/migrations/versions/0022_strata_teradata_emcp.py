"""strata teradata enterprise mcp: a project's Teradata Enterprise MCP server (base URL, version,
namespace or connection ID) and its access token by reference to the secret store

Revision ID: 0022
Revises: 0021
Create Date: 2026-11-27 18:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0022'
down_revision: Union[str, Sequence[str], None] = '0021'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_teradata_emcp',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('base_url', sa.String(length=300), nullable=False),
    sa.Column('version', sa.String(length=16), nullable=False),
    sa.Column('namespace', sa.String(length=64), nullable=True),
    sa.Column('connection_id', sa.String(length=128), nullable=True),
    sa.Column('params', sa.JSON(), nullable=False),
    sa.Column('secret_ref', sa.String(length=200), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('status_detail', sa.String(length=300), nullable=True),
    sa.Column('checked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_teradata_emcp', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_teradata_emcp_tenant_id'), ['tenant_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('strata_teradata_emcp', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_teradata_emcp_tenant_id'))

    op.drop_table('strata_teradata_emcp')
