"""controller heartbeats

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-23 09:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0007'
down_revision: Union[str, Sequence[str], None] = '0006'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('controller_heartbeats',
    sa.Column('replica', sa.String(length=80), nullable=False),
    sa.Column('region', sa.String(length=32), nullable=False),
    sa.Column('role', sa.String(length=16), nullable=False),
    sa.Column('last_pass_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_pass_s', sa.Float(), nullable=False),
    sa.Column('passes', sa.Integer(), nullable=False),
    sa.Column('failures', sa.Integer(), nullable=False),
    sa.PrimaryKeyConstraint('replica')
    )
    op.create_index(op.f('ix_controller_heartbeats_region'), 'controller_heartbeats', ['region'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_controller_heartbeats_region'), table_name='controller_heartbeats')
    op.drop_table('controller_heartbeats')
