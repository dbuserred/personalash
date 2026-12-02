"""principals.external_id unique per tenant: one person at an identity provider several tenants use
(the same issuer and subject) can be a member of each through SSO; a Git sign-in identity
("github|<id>") stays one principal across all tenants

Revision ID: 0034
Revises: 0033
Create Date: 2026-12-02 20:00:00.000000
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = '0034'
down_revision: Union[str, Sequence[str], None] = '0033'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

GIT = "external_id LIKE 'github|%'"


def upgrade() -> None:
    with op.batch_alter_table('principals', schema=None) as batch_op:
        batch_op.drop_constraint('uq_principal_external_id', type_='unique')
        batch_op.create_unique_constraint('uq_principal_tenant_external_id', ['tenant_id', 'external_id'])
        batch_op.create_index('uq_principal_git_external_id', ['external_id'], unique=True,
                              postgresql_where=sa.text(GIT), sqlite_where=sa.text(GIT))


def downgrade() -> None:
    # Fails while one external identity is a member of several tenants: those rows must go first.
    with op.batch_alter_table('principals', schema=None) as batch_op:
        batch_op.drop_index('uq_principal_git_external_id')
        batch_op.drop_constraint('uq_principal_tenant_external_id', type_='unique')
        batch_op.create_unique_constraint('uq_principal_external_id', ['external_id'])
