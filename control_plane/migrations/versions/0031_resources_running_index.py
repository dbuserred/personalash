"""a partial index on the running computes (resources where current_cu > 0): placing a wake read
every resource to find the few hundred running ones, about 11 times a wake; at 250,000 databases
that was seconds a wake on a local store and far longer on a small RDS instance

Revision ID: 0031
Revises: 0030
Create Date: 2026-11-30 06:00:00.000000
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = '0031'
down_revision: Union[str, Sequence[str], None] = '0030'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index('ix_resources_running', 'resources', ['region'], unique=False,
                    postgresql_where=sa.text('current_cu > 0'), sqlite_where=sa.text('current_cu > 0'))


def downgrade() -> None:
    op.drop_index('ix_resources_running', table_name='resources')
