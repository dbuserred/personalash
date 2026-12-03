"""tenants.created_by_account and created_by_email: who created each tenant, for the per-account cap
on Free organizations (limits.check_free_orgs). Existing tenants are filled in: a Strata
organization's first membership is its creator's (POST /strata/v1/orgs made it with the
organization); a self-serve sign-up's first user is whoever signed up (email or Git). Tenants a
platform administrator onboarded stay unattributed

Revision ID: 0037
Revises: 0036
Create Date: 2026-12-03 18:00:00.000000
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = '0037'
down_revision: Union[str, Sequence[str], None] = '0036'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        batch_op.add_column(sa.Column('created_by_account', sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column('created_by_email', sa.String(length=320), nullable=True))
        batch_op.create_index(batch_op.f('ix_tenants_created_by_account'), ['created_by_account'], unique=False)
        batch_op.create_index(batch_op.f('ix_tenants_created_by_email'), ['created_by_email'], unique=False)
    # Accounts already over the cap keep what they have; they only can't create more Free ones.
    op.execute(sa.text(
        "UPDATE tenants SET created_by_account = (SELECT m.account_id FROM strata_memberships m"
        " WHERE m.tenant_id = tenants.id ORDER BY m.created_at, m.id LIMIT 1)"))
    # Self-serve sign-ups (email or Git) and Strata organizations; contracted onboarding by a
    # platform administrator (POST /v1/tenants) names its first user with auth_source 'sso'.
    op.execute(sa.text(
        "UPDATE tenants SET created_by_email = (SELECT CASE WHEN p.auth_source IN ('email', 'git')"
        " THEN lower(p.email) END FROM principals p WHERE p.tenant_id = tenants.id AND p.kind = 'user'"
        " ORDER BY p.created_at, p.id LIMIT 1)"))


def downgrade() -> None:
    with op.batch_alter_table('tenants', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_tenants_created_by_email'))
        batch_op.drop_index(batch_op.f('ix_tenants_created_by_account'))
        batch_op.drop_column('created_by_email')
        batch_op.drop_column('created_by_account')
