"""password reset links for Strata accounts: strata_email_tokens.bound_to (a fingerprint of the
account's email and password hash when a reset link was sent)

Revision ID: 0033
Revises: 0032
Create Date: 2026-12-02 18:00:00.000000
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = '0033'
down_revision: Union[str, Sequence[str], None] = '0032'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('strata_email_tokens', schema=None) as batch_op:
        batch_op.add_column(sa.Column('bound_to', sa.String(length=64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('strata_email_tokens', schema=None) as batch_op:
        batch_op.drop_column('bound_to')
