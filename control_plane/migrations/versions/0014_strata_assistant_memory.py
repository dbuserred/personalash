"""strata assistant memory: server-side conversations with append-only turns, tool calls with approvals, memories, and episodic events

Revision ID: 0014
Revises: 0013
Create Date: 2026-11-26 22:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0014'
down_revision: Union[str, Sequence[str], None] = '0013'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_ai_conversations',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('owner_id', sa.String(length=40), nullable=False),
    sa.Column('principal_id', sa.String(length=32), nullable=True),
    sa.Column('title', sa.String(length=200), nullable=False),
    sa.Column('state', sa.String(length=24), nullable=False),
    sa.Column('lease_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('turns', sa.Integer(), nullable=False),
    sa.Column('last_turn_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('summarized_seq', sa.Integer(), nullable=False),
    sa.Column('summary_after', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_ai_conversations', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_ai_conversations_last_turn_at'), ['last_turn_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_conversations_owner_id'), ['owner_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_conversations_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_conversations_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_ai_turns',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('conversation_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('seq', sa.Integer(), nullable=False),
    sa.Column('role', sa.String(length=16), nullable=False),
    sa.Column('content', sa.JSON(), nullable=False),
    sa.Column('meta', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('conversation_id', 'seq', name='uq_strata_ai_turn_seq')
    )
    with op.batch_alter_table('strata_ai_turns', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_ai_turns_conversation_id'), ['conversation_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_turns_created_at'), ['created_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_turns_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_ai_tool_calls',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('conversation_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('tool_use_id', sa.String(length=64), nullable=False),
    sa.Column('turn_seq', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('input', sa.JSON(), nullable=False),
    sa.Column('input_sha256', sa.String(length=64), nullable=False),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('state', sa.String(length=24), nullable=False),
    sa.Column('proposal', sa.JSON(), nullable=True),
    sa.Column('result', sa.JSON(), nullable=True),
    sa.Column('decided_by', sa.String(length=40), nullable=True),
    sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('conversation_id', 'tool_use_id', name='uq_strata_ai_tool_call')
    )
    with op.batch_alter_table('strata_ai_tool_calls', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_ai_tool_calls_conversation_id'), ['conversation_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_tool_calls_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_ai_memories',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('scope', sa.String(length=16), nullable=False),
    sa.Column('owner_id', sa.String(length=40), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('content', sa.Text(), nullable=False),
    sa.Column('source', sa.String(length=16), nullable=False),
    sa.Column('created_by', sa.String(length=40), nullable=True),
    sa.Column('created_conversation', sa.String(length=32), nullable=True),
    sa.Column('created_turn', sa.Integer(), nullable=True),
    sa.Column('created_call', sa.String(length=64), nullable=True),
    sa.Column('updated_by', sa.String(length=40), nullable=True),
    sa.Column('updated_source', sa.String(length=16), nullable=True),
    sa.Column('updated_conversation', sa.String(length=32), nullable=True),
    sa.Column('updated_turn', sa.Integer(), nullable=True),
    sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('project_id', 'scope', 'owner_id', 'name', name='uq_strata_ai_memory')
    )
    with op.batch_alter_table('strata_ai_memories', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_ai_memories_last_used_at'), ['last_used_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_memories_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_memories_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_ai_events',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('owner_id', sa.String(length=40), nullable=False),
    sa.Column('conversation_id', sa.String(length=32), nullable=True),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('text', sa.String(length=300), nullable=False),
    sa.Column('terms', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_ai_events', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_ai_events_conversation_id'), ['conversation_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_events_created_at'), ['created_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_events_owner_id'), ['owner_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_events_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_ai_events_tenant_id'), ['tenant_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('strata_ai_events', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_ai_events_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_events_project_id'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_events_owner_id'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_events_created_at'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_events_conversation_id'))
    op.drop_table('strata_ai_events')
    with op.batch_alter_table('strata_ai_memories', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_ai_memories_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_memories_project_id'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_memories_last_used_at'))
    op.drop_table('strata_ai_memories')
    with op.batch_alter_table('strata_ai_tool_calls', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_ai_tool_calls_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_tool_calls_conversation_id'))
    op.drop_table('strata_ai_tool_calls')
    with op.batch_alter_table('strata_ai_turns', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_ai_turns_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_turns_created_at'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_turns_conversation_id'))
    op.drop_table('strata_ai_turns')
    with op.batch_alter_table('strata_ai_conversations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_ai_conversations_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_conversations_project_id'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_conversations_owner_id'))
        batch_op.drop_index(batch_op.f('ix_strata_ai_conversations_last_turn_at'))
    op.drop_table('strata_ai_conversations')
