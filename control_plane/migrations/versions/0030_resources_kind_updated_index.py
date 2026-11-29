"""an index on resources (kind, updated_at): the gateway sync reads only the endpoints changed since
its last run instead of every endpoint (at 250,000 databases the full read took seconds a pass)

Revision ID: 0030
Revises: 0029
Create Date: 2026-11-29 12:00:00.000000
"""
from typing import Sequence, Union

from alembic import op


revision: str = '0030'
down_revision: Union[str, Sequence[str], None] = '0029'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index('ix_resources_kind_updated', 'resources', ['kind', 'updated_at'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_resources_kind_updated', table_name='resources')
