"""iam: AWS IAM-style policies on Strata (customer policies, attachments, guardrails, tags), AWS IAM
trust bindings for signing in with an AWS identity, single-use sign-in nonces, and what each
short-lived token was issued on

Numbered 0029 to leave 0023-0028 to work landing in parallel; it revises 0022 for now and is
re-pointed at the last of those when they merge.

Revision ID: 0029
Revises: 0022
Create Date: 2026-11-27 03:28:18.367550
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0029'
down_revision: Union[str, Sequence[str], None] = '0022'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('iam_attachments',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('policy_id', sa.String(length=64), nullable=False),
    sa.Column('target_type', sa.String(length=16), nullable=False),
    sa.Column('target_id', sa.String(length=64), nullable=False),
    sa.Column('purpose', sa.String(length=16), nullable=False),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('policy_id', 'target_type', 'target_id', 'purpose', name='uq_iam_attachment')
    )
    with op.batch_alter_table('iam_attachments', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_iam_attachments_policy_id'), ['policy_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_iam_attachments_target_id'), ['target_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_iam_attachments_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('iam_nonces',
    sa.Column('nonce_hash', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('nonce_hash')
    )
    with op.batch_alter_table('iam_nonces', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_iam_nonces_created_at'), ['created_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_iam_nonces_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('iam_org_state',
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('generation', sa.Integer(), nullable=False),
    sa.Column('active', sa.Boolean(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('tenant_id')
    )
    op.create_table('iam_policies',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=128), nullable=False),
    sa.Column('description', sa.String(length=500), nullable=True),
    sa.Column('document', sa.JSON(), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'name', name='uq_iam_policy_name')
    )
    with op.batch_alter_table('iam_policies', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_iam_policies_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('iam_tags',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('target_type', sa.String(length=16), nullable=False),
    sa.Column('target_id', sa.String(length=64), nullable=False),
    sa.Column('tags', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'target_type', 'target_id', name='uq_iam_tags')
    )
    with op.batch_alter_table('iam_tags', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_iam_tags_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('iam_token_contexts',
    sa.Column('credential_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('source', sa.String(length=16), nullable=False),
    sa.Column('binding_id', sa.String(length=32), nullable=True),
    sa.Column('arn', sa.String(length=300), nullable=True),
    sa.Column('account', sa.String(length=12), nullable=True),
    sa.Column('userid', sa.String(length=200), nullable=True),
    sa.Column('username', sa.String(length=200), nullable=True),
    sa.Column('mfa_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('credential_id')
    )
    with op.batch_alter_table('iam_token_contexts', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_iam_token_contexts_expires_at'), ['expires_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_iam_token_contexts_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('iam_trust_bindings',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('account_id', sa.String(length=12), nullable=False),
    sa.Column('principal_patterns', sa.JSON(), nullable=False),
    sa.Column('allow_users', sa.Boolean(), nullable=False),
    sa.Column('principal_id', sa.String(length=32), nullable=False),
    sa.Column('role', sa.String(length=16), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=True),
    sa.Column('max_session_s', sa.Integer(), nullable=False),
    sa.Column('conditions', sa.JSON(), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('iam_trust_bindings', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_iam_trust_bindings_tenant_id'), ['tenant_id'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('iam_trust_bindings', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_iam_trust_bindings_tenant_id'))

    op.drop_table('iam_trust_bindings')
    with op.batch_alter_table('iam_token_contexts', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_iam_token_contexts_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_iam_token_contexts_expires_at'))

    op.drop_table('iam_token_contexts')
    with op.batch_alter_table('iam_tags', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_iam_tags_tenant_id'))

    op.drop_table('iam_tags')
    with op.batch_alter_table('iam_policies', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_iam_policies_tenant_id'))

    op.drop_table('iam_policies')
    op.drop_table('iam_org_state')
    with op.batch_alter_table('iam_nonces', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_iam_nonces_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_iam_nonces_created_at'))

    op.drop_table('iam_nonces')
    with op.batch_alter_table('iam_attachments', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_iam_attachments_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_iam_attachments_target_id'))
        batch_op.drop_index(batch_op.f('ix_iam_attachments_policy_id'))

    op.drop_table('iam_attachments')
