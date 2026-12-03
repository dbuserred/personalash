"""inactive Free projects are paused: strata_project_activity, each Strata project's activity clock
and auto-pause state (warned, pausing, paused, restoring, expired), with the pre-pause backups

Revision ID: 0035
Revises: 0034
Create Date: 2026-12-02 20:00:00.000000
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = '0035'
down_revision: Union[str, Sequence[str], None] = '0034'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_project_activity',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('last_activity_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_source', sa.String(length=32), nullable=True),
    sa.Column('state', sa.String(length=16), nullable=False),
    sa.Column('warned_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('pause_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('paused_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('restore_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('paused_notice_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('reminded_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('expired_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('restored_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('backup_ids', sa.JSON(), nullable=False),
    sa.Column('operation_id', sa.String(length=32), nullable=True),
    sa.Column('cycle', sa.Integer(), nullable=False),
    sa.Column('last_error', sa.String(length=500), nullable=True),
    sa.Column('notices', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_project_activity', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_project_activity_last_activity_at'), ['last_activity_at'],
                              unique=False)
        batch_op.create_index(batch_op.f('ix_strata_project_activity_state'), ['state'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_project_activity_tenant_id'), ['tenant_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('strata_project_activity', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_project_activity_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_project_activity_state'))
        batch_op.drop_index(batch_op.f('ix_strata_project_activity_last_activity_at'))

    op.drop_table('strata_project_activity')
