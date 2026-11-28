"""strata notebooks: a project's notebooks (SQL, Analytics, Teradata and Markdown cells, `{{name}}`
parameters, an optimistic-concurrency version) and their cells with each one's capped last output

Revision ID: 0029
Revises: 0028
Create Date: 2026-11-27 22:20:48.971092
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0029'
down_revision: Union[str, Sequence[str], None] = '0028'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('strata_notebook_cells',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('notebook_id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('position', sa.Integer(), nullable=False),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('source', sa.Text(), nullable=False),
    sa.Column('options', sa.JSON(), nullable=False),
    sa.Column('output', sa.JSON(), nullable=True),
    sa.Column('output_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('output_ms', sa.Float(), nullable=True),
    sa.Column('output_error', sa.String(length=500), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_notebook_cells', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_notebook_cells_notebook_id'), ['notebook_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_notebook_cells_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('strata_notebooks',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('tenant_id', sa.String(length=32), nullable=False),
    sa.Column('project_id', sa.String(length=32), nullable=False),
    sa.Column('title', sa.String(length=200), nullable=False),
    sa.Column('params', sa.JSON(), nullable=False),
    sa.Column('save_outputs', sa.Boolean(), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('created_by', sa.String(length=32), nullable=True),
    sa.Column('updated_by', sa.String(length=32), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('strata_notebooks', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_strata_notebooks_project_id'), ['project_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_strata_notebooks_tenant_id'), ['tenant_id'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('strata_notebooks', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_notebooks_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_notebooks_project_id'))

    op.drop_table('strata_notebooks')
    with op.batch_alter_table('strata_notebook_cells', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_strata_notebook_cells_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_strata_notebook_cells_notebook_id'))

    op.drop_table('strata_notebook_cells')
