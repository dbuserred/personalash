"""alert integrations: Slack, Microsoft Teams, ServiceNow, Freshservice and Jira channels, and
the tickets and messages alerts become there

Revision ID: 0011
Revises: 0010
Create Date: 2026-11-26 20:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0011'
down_revision: Union[str, Sequence[str], None] = '0010'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('alert_links',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('alert_id', sa.String(length=32), nullable=False),
    sa.Column('channel_id', sa.String(length=32), nullable=False),
    sa.Column('provider', sa.String(length=16), nullable=False),
    sa.Column('correlation_id', sa.String(length=100), nullable=False),
    sa.Column('external_id', sa.String(length=200), nullable=False),
    sa.Column('external_key', sa.String(length=100), nullable=True),
    sa.Column('url', sa.String(length=500), nullable=True),
    sa.Column('state', sa.String(length=16), nullable=False),
    sa.Column('data', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('alert_id', 'channel_id', name='uq_alert_link')
    )
    with op.batch_alter_table('alert_links', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_alert_links_alert_id'), ['alert_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_alert_links_tenant_id'), ['tenant_id'], unique=False)
    with op.batch_alter_table('notification_channels', schema=None) as batch_op:
        batch_op.add_column(sa.Column('config', sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column('credentials_ref', sa.String(length=200), nullable=True))
    with op.batch_alter_table('notifications', schema=None) as batch_op:
        batch_op.add_column(sa.Column('last_status', sa.Integer(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('notifications', schema=None) as batch_op:
        batch_op.drop_column('last_status')
    with op.batch_alter_table('notification_channels', schema=None) as batch_op:
        batch_op.drop_column('credentials_ref')
        batch_op.drop_column('config')
    with op.batch_alter_table('alert_links', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_alert_links_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_alert_links_alert_id'))
    op.drop_table('alert_links')
