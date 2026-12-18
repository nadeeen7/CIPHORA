"""chain_of_custody

Revision ID: 0002_chain_of_custody
Revises: 0001_initial_schema
Create Date: 2026-10-30 15:20:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '0002_chain_of_custody'
down_revision: Union[str, None] = '0001_initial_schema'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    # 1. Add current_custodian_id to report table
    op.add_column('report', sa.Column('current_custodian_id', sa.Integer(), nullable=True))
    op.create_foreign_key(
        'fk_report_current_custodian',
        'report', 'login',
        ['current_custodian_id'], ['login_id'],
        ondelete='SET NULL'
    )

    # 2. Create chain_of_custody table
    op.create_table(
        'chain_of_custody',
        sa.Column('custody_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('report_id', sa.Integer(), nullable=False),
        sa.Column('crime_id', sa.Integer(), nullable=True),
        sa.Column('actor_id', sa.Integer(), nullable=True),
        sa.Column('action_type', sa.String(length=50), nullable=False),
        sa.Column('event_timestamp', sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.Column('source_custodian_id', sa.Integer(), nullable=True),
        sa.Column('destination_custodian_id', sa.Integer(), nullable=True),
        sa.Column('transfer_status', sa.String(length=30), server_default='COMPLETED', nullable=False),
        sa.Column('integrity_status', sa.String(length=30), server_default='VERIFIED', nullable=False),
        sa.Column('notes', sa.String(length=500), nullable=True),
        sa.ForeignKeyConstraint(['report_id'], ['report.report_id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['crime_id'], ['crime.crime_id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['actor_id'], ['login.login_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['source_custodian_id'], ['login.login_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['destination_custodian_id'], ['login.login_id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('custody_id')
    )
    op.create_index(op.f('ix_chain_of_custody_report_id'), 'chain_of_custody', ['report_id'], unique=False)
    op.create_index(op.f('ix_chain_of_custody_crime_id'), 'chain_of_custody', ['crime_id'], unique=False)
    op.create_index(op.f('ix_chain_of_custody_actor_id'), 'chain_of_custody', ['actor_id'], unique=False)
    op.create_index(op.f('ix_chain_of_custody_action_type'), 'chain_of_custody', ['action_type'], unique=False)
    op.create_index(op.f('ix_chain_of_custody_event_timestamp'), 'chain_of_custody', ['event_timestamp'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_chain_of_custody_event_timestamp'), table_name='chain_of_custody')
    op.drop_index(op.f('ix_chain_of_custody_action_type'), table_name='chain_of_custody')
    op.drop_index(op.f('ix_chain_of_custody_actor_id'), table_name='chain_of_custody')
    op.drop_index(op.f('ix_chain_of_custody_crime_id'), table_name='chain_of_custody')
    op.drop_index(op.f('ix_chain_of_custody_report_id'), table_name='chain_of_custody')
    op.drop_table('chain_of_custody')
    op.drop_constraint('fk_report_current_custodian', 'report', type_='foreignkey')
    op.drop_column('report', 'current_custodian_id')
