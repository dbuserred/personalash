"""strata sign-in providers: a project's end-user OAuth/OIDC providers (built-in and custom; secrets in
the vault by id), the provider sign-ins in flight, the implicit-flow switch, and Google identities
linked to console accounts

Revision ID: 0018
Revises: 0017
Create Date: 2026-11-27 00:41:13.369134
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0018'
down_revision: Union[str, Sequence[str], None] = '0017'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_auth_providers',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('provider', sa.String(length=64), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('client_id', sa.String(length=500), nullable=True),
    sa.Column('secret_id', sa.String(length=32), nullable=True),
    sa.Column('config', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'provider', name='uq_strata_auth_provider')
    )
    with op.batch_alter_table('strata_auth_providers', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_auth_providers_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_auth_providers_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_google_identities',
    sa.Column('google_sub', sa.String(length=255), nullable=False),
    sa.Column('account_id', sa.String(length=32), nullable=False),
    sa.Column('email', sa.String(length=320), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('google_sub'),
    sa.UniqueConstraint('account_id')
    )
    op.create_table('strata_oauth_states',
    sa.Column('state_hash', sa.String(length=64), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('provider', sa.String(length=64), nullable=False),
    sa.Column('nonce', sa.String(length=64), nullable=False),
    sa.Column('code_verifier', sa.String(length=128), nullable=False),
    sa.Column('redirect_uri', sa.String(length=500), nullable=False),
    sa.Column('redirect_to', sa.String(length=2000), nullable=True),
    sa.Column('flow', sa.String(length=16), nullable=False),
    sa.Column('code_challenge', sa.String(length=128), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('consumed_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('state_hash')
    )
    with op.batch_alter_table('strata_oauth_states', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_oauth_states_project_id'), ['project_id'], unique=False)

    with op.batch_alter_table('strata_auth_settings', schema=None) as batch_op:
        batch_op.add_column(sa.Column('allow_implicit_flow', sa.Boolean(), nullable=False,
                                      server_default=sa.false()))
    with op.batch_alter_table('strata_auth_settings', schema=None) as batch_op:
        batch_op.alter_column('allow_implicit_flow', server_default=None)



def downgrade() -> None:
    with op.batch_alter_table('strata_auth_settings', schema=None) as batch_op:
        batch_op.drop_column('allow_implicit_flow')

    with op.batch_alter_table('strata_oauth_states', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_oauth_states_project_id'))

    op.drop_table('strata_oauth_states')
    op.drop_table('strata_google_identities')
    with op.batch_alter_table('strata_auth_providers', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_auth_providers_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_auth_providers_project_id'))

    op.drop_table('strata_auth_providers')
