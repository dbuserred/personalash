"""strata dashboards: dashboard definitions, widgets and their latest results

Revision ID: 0011
Revises: 0010
Create Date: 2026-11-26 20:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0011'
down_revision: Union[str, Sequence[str], None] = '0010'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_dashboards',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('title', sa.String(length=200), nullable=False),
    sa.Column('source_kind', sa.String(length=16), nullable=False),
    sa.Column('source_id', sa.String(length=32), nullable=True),
    sa.Column('refresh_every_s', sa.Integer(), nullable=False),
    sa.Column('next_refresh_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('lease_owner', sa.String(length=64), nullable=True),
    sa.Column('lease_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_refreshed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_status', sa.String(length=16), nullable=True),
    sa.Column('last_note', sa.String(length=300), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_dashboards', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_dashboards_next_refresh_at'), ['next_refresh_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_dashboards_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_dashboards_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_widgets',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('dashboard_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('title', sa.String(length=200), nullable=False),
    sa.Column('query', sa.Text(), nullable=False),
    sa.Column('chart', sa.String(length=16), nullable=False),
    sa.Column('x', sa.String(length=63), nullable=True),
    sa.Column('y', sa.String(length=63), nullable=True),
    sa.Column('group_by', sa.String(length=63), nullable=True),
    sa.Column('position', sa.Integer(), nullable=False),
    sa.Column('options', sa.JSON(), nullable=False),
    sa.Column('result', sa.JSON(), nullable=True),
    sa.Column('refreshed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('duration_ms', sa.Float(), nullable=True),
    sa.Column('error', sa.String(length=500), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_widgets', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_widgets_dashboard_id'), ['dashboard_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_widgets_tenant_id'), ['tenant_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('strata_widgets', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_widgets_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_widgets_dashboard_id'))
    op.drop_table('strata_widgets')
    with op.batch_alter_table('strata_dashboards', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_dashboards_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_dashboards_project_id'))
        batch_op.drop_index(batch_op.f('ix_strata_dashboards_next_refresh_at'))
    op.drop_table('strata_dashboards')
