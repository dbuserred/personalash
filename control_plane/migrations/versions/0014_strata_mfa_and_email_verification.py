"""strata mfa and email verification: two-factor sign-in for accounts (factors, recovery codes,
challenges), organization settings, email-change links, and each project's end-user auth settings

Every project that exists before this revision gets an auth-settings row with confirmation emails
off, so its end-user sign-up keeps answering as it did; projects made later have no row until
their settings are changed, which means confirmation emails on.

Revision ID: 0014
Revises: 0013
Create Date: 2026-11-26 21:08:41.778627
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0014'
down_revision: Union[str, Sequence[str], None] = '0013'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_auth_settings',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('confirm_email', sa.Boolean(), nullable=False),
    sa.Column('site_url', sa.String(length=500), nullable=True),
    sa.Column('redirect_urls', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_auth_settings', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_auth_settings_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_mfa_challenges',
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('account_id', sa.String(length=32), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('token_hash')
    )
    with op.batch_alter_table('strata_mfa_challenges', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_mfa_challenges_account_id'), ['account_id'], unique=False)

    op.create_table('strata_mfa_factors',
    sa.Column('account_id', sa.String(length=32), nullable=False),
    sa.Column('secret_enc', sa.Text(), nullable=False),
    sa.Column('confirmed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_step', sa.BigInteger(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('account_id')
    )
    op.create_table('strata_org_settings',
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('require_mfa', sa.Boolean(), nullable=False),
    sa.Column('updated_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('tenant_id')
    )
    op.create_table('strata_recovery_codes',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('account_id', sa.String(length=32), nullable=False),
    sa.Column('code_hash', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('code_hash')
    )
    with op.batch_alter_table('strata_recovery_codes', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_recovery_codes_account_id'), ['account_id'], unique=False)

    with op.batch_alter_table('strata_email_tokens', schema=None) as batch_op:
        batch_op.add_column(sa.Column('new_email', sa.String(length=320), nullable=True))

    # Existing projects keep their current sign-up behaviour (no confirmation email).
    op.execute(sa.text(
        "INSERT INTO strata_auth_settings (project_id, tenant_id, confirm_email, redirect_urls, created_at, updated_at) "
        "SELECT id, tenant_id, :off, '[]', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP FROM projects WHERE deleted_at IS NULL"
    ).bindparams(off=False))



def downgrade() -> None:
    with op.batch_alter_table('strata_email_tokens', schema=None) as batch_op:
        batch_op.drop_column('new_email')

    with op.batch_alter_table('strata_recovery_codes', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_recovery_codes_account_id'))

    op.drop_table('strata_recovery_codes')
    op.drop_table('strata_org_settings')
    op.drop_table('strata_mfa_factors')
    with op.batch_alter_table('strata_mfa_challenges', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_mfa_challenges_account_id'))

    op.drop_table('strata_mfa_challenges')
    with op.batch_alter_table('strata_auth_settings', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_auth_settings_tenant_id'))

    op.drop_table('strata_auth_settings')
