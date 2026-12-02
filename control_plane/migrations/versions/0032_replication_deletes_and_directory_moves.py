"""asynchronous shipping carries deletions (replication_deletes) and keyset positions
(replication_watermarks.cursors); a directory move promotion couldn't make is kept and retried
(directory_moves)

Revision ID: 0032
Revises: 0031
Create Date: 2026-12-02 12:00:00.000000
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = '0032'
down_revision: Union[str, Sequence[str], None] = '0031'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('replication_deletes',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('table_name', sa.String(length=64), nullable=False),
    sa.Column('pk', sa.Text(), nullable=False),
    sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('replication_deletes', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_replication_deletes_table_name'), ['table_name'], unique=False)

    op.create_table('directory_moves',
    sa.Column('home_region', sa.String(length=32), nullable=False),
    sa.Column('to_region', sa.String(length=32), nullable=False),
    sa.Column('requested_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('attempts', sa.Integer(), nullable=False),
    sa.Column('last_error', sa.String(length=300), nullable=True),
    sa.PrimaryKeyConstraint('home_region')
    )
    with op.batch_alter_table('replication_watermarks', schema=None) as batch_op:
        batch_op.add_column(sa.Column('cursors', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('replication_watermarks', schema=None) as batch_op:
        batch_op.drop_column('cursors')
    op.drop_table('directory_moves')
    with op.batch_alter_table('replication_deletes', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_replication_deletes_table_name'))
    op.drop_table('replication_deletes')
