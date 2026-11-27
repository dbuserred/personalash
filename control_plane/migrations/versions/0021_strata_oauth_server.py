"""strata oauth server: a project's OAuth 2.1 authorization server settings and CORS origins, its
registered OAuth clients (secrets kept as SHA-256), and its ES256 signing keys (private keys in the
vault by reference)

Revision ID: 0021
Revises: 0018 (for now: 0019 and 0020 are being added in parallel; re-point this at 0020 when they land)
Create Date: 2026-11-27 01:17:24.526628
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0021'
down_revision: Union[str, Sequence[str], None] = '0018'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_oauth_clients',
    sa.Column('id', sa.String(length=40), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('logo_url', sa.String(length=500), nullable=True),
    sa.Column('client_type', sa.String(length=16), nullable=False),
    sa.Column('secret_hash', sa.String(length=64), nullable=True),
    sa.Column('secret_hint', sa.String(length=16), nullable=True),
    sa.Column('redirect_uris', sa.JSON(), nullable=False),
    sa.Column('scopes', sa.JSON(), nullable=False),
    sa.Column('access_ttl_s', sa.Integer(), nullable=False),
    sa.Column('refresh_ttl_s', sa.Integer(), nullable=False),
    sa.Column('dynamic', sa.Boolean(), nullable=False),
    sa.Column('verified', sa.Boolean(), nullable=False),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_oauth_clients', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_oauth_clients_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_oauth_clients_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_oauth_keys',
    sa.Column('kid', sa.String(length=40), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('alg', sa.String(length=10), nullable=False),
    sa.Column('public_jwk', sa.JSON(), nullable=False),
    sa.Column('secret_ref', sa.String(length=200), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('retired_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('kid')
    )
    with op.batch_alter_table('strata_oauth_keys', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_oauth_keys_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_oauth_keys_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_oauth_servers',
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('dynamic_registration', sa.Boolean(), nullable=False),
    sa.Column('login_url', sa.String(length=500), nullable=True),
    sa.Column('custom_scopes', sa.JSON(), nullable=False),
    sa.Column('cors_origins', sa.JSON(), nullable=False),
    sa.Column('cors_public_read', sa.Boolean(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('project_id')
    )
    with op.batch_alter_table('strata_oauth_servers', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_oauth_servers_tenant_id'), ['tenant_id'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('strata_oauth_servers', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_oauth_servers_tenant_id'))

    op.drop_table('strata_oauth_servers')
    with op.batch_alter_table('strata_oauth_keys', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_oauth_keys_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_oauth_keys_project_id'))

    op.drop_table('strata_oauth_keys')
    with op.batch_alter_table('strata_oauth_clients', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_oauth_clients_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_oauth_clients_project_id'))

    op.drop_table('strata_oauth_clients')
