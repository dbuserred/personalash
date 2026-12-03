"""Strata Cache: strata_caches, each project's cache settings (the Valkey ACL user's generation and
password hash, direct TLS access and its allow-list) and the meter's last reading

Revision ID: 0036
Revises: 0035
Create Date: 2026-12-03 12:00:00.000000
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = '0036'
down_revision: Union[str, Sequence[str], None] = '0035'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_caches',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('resource_id', sa.String(length=32), nullable=True),
    sa.Column('generation', sa.Integer(), nullable=False),
    sa.Column('password_hash', sa.String(length=64), nullable=True),
    sa.Column('reveal_ref', sa.String(length=200), nullable=True),
    sa.Column('password_set_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('revealed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('direct_enabled', sa.Boolean(), nullable=False),
    sa.Column('cidrs', sa.JSON(), nullable=False),
    sa.Column('used_bytes', sa.BigInteger(), nullable=False),
    sa.Column('keys', sa.Integer(), nullable=False),
    sa.Column('measured_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('over_quota', sa.Boolean(), nullable=False),
    sa.Column('acl_state', sa.String(length=16), nullable=False),
    sa.Column('acl_applied_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_error', sa.String(length=300), nullable=True),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_caches', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_caches_tenant_id'), ['tenant_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('strata_caches', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_caches_tenant_id'))

    op.drop_table('strata_caches')
