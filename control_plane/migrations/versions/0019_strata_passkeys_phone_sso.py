"""strata passkeys, phone sign-in and SAML SSO: a project's end-user sign-in methods (passkeys, SMS
codes and their provider, SAML identity providers and the email domains routed to them), the daily
SMS count per project, and console accounts' passkeys with their WebAuthn challenges

Revision ID: 0019
Revises: 0017 (temporarily: 0018 is written in parallel; this revises 0018 once both are merged)
Create Date: 2026-11-27 00:42:33.661189
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0019'
down_revision: Union[str, Sequence[str], None] = '0017'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_account_passkeys',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('account_id', sa.String(length=32), nullable=False),
    sa.Column('credential_id', sa.String(length=1400), nullable=False),
    sa.Column('public_key', sa.Text(), nullable=False),
    sa.Column('sign_count', sa.BigInteger(), nullable=False),
    sa.Column('aaguid', sa.String(length=36), nullable=True),
    sa.Column('transports', sa.JSON(), nullable=False),
    sa.Column('backed_up', sa.Boolean(), nullable=False),
    sa.Column('user_handle', sa.String(length=100), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('credential_id')
    )
    with op.batch_alter_table('strata_account_passkeys', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_account_passkeys_account_id'), ['account_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_account_passkeys_user_handle'), ['user_handle'], unique=False)

    op.create_table('strata_auth_methods',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('passkeys_enabled', sa.Boolean(), nullable=False),
    sa.Column('passkey_rp_id', sa.String(length=253), nullable=True),
    sa.Column('phone_enabled', sa.Boolean(), nullable=False),
    sa.Column('phone_provider', sa.String(length=16), nullable=True),
    sa.Column('phone_config', sa.JSON(), nullable=False),
    sa.Column('phone_secret_ref', sa.String(length=200), nullable=True),
    sa.Column('phone_countries', sa.JSON(), nullable=False),
    sa.Column('saml_idp_initiated', sa.Boolean(), nullable=False),
    sa.Column('updated_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_auth_methods', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_auth_methods_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_saml_domains',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('provider_id', sa.String(length=32), nullable=False),
    sa.Column('domain', sa.String(length=253), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'domain', name='uq_strata_saml_domain')
    )
    with op.batch_alter_table('strata_saml_domains', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_saml_domains_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_saml_domains_provider_id'), ['provider_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_saml_domains_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_saml_providers',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('entity_id', sa.String(length=1000), nullable=False),
    sa.Column('sso_url', sa.String(length=1000), nullable=False),
    sa.Column('sso_binding', sa.String(length=16), nullable=False),
    sa.Column('certs', sa.JSON(), nullable=False),
    sa.Column('metadata_url', sa.String(length=1000), nullable=True),
    sa.Column('metadata_xml', sa.Text(), nullable=True),
    sa.Column('attribute_mapping', sa.JSON(), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'entity_id', name='uq_strata_saml_entity')
    )
    with op.batch_alter_table('strata_saml_providers', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_saml_providers_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_saml_providers_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_sms_usage',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('day', sa.String(length=10), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('sent', sa.Integer(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id', 'day')
    )
    with op.batch_alter_table('strata_sms_usage', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_sms_usage_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_webauthn_challenges',
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('purpose', sa.String(length=16), nullable=False),
    sa.Column('account_id', sa.String(length=32), nullable=True),
    sa.Column('ref', sa.String(length=100), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('token_hash')
    )
    with op.batch_alter_table('strata_webauthn_challenges', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_webauthn_challenges_account_id'), ['account_id'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('strata_webauthn_challenges', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_webauthn_challenges_account_id'))

    op.drop_table('strata_webauthn_challenges')
    with op.batch_alter_table('strata_sms_usage', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_sms_usage_tenant_id'))

    op.drop_table('strata_sms_usage')
    with op.batch_alter_table('strata_saml_providers', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_saml_providers_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_saml_providers_project_id'))

    op.drop_table('strata_saml_providers')
    with op.batch_alter_table('strata_saml_domains', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_saml_domains_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_saml_domains_provider_id'))
        batch_op.drop_index(batch_op.f('ix_strata_saml_domains_project_id'))

    op.drop_table('strata_saml_domains')
    with op.batch_alter_table('strata_auth_methods', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_auth_methods_tenant_id'))

    op.drop_table('strata_auth_methods')
    with op.batch_alter_table('strata_account_passkeys', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_account_passkeys_user_handle'))
        batch_op.drop_index(batch_op.f('ix_strata_account_passkeys_account_id'))

    op.drop_table('strata_account_passkeys')
