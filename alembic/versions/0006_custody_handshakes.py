"""custody_handshakes

Revision ID: 0006_custody_handshakes
Revises: 0005_court_dossiers
Create Date: 2026-11-01 13:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '0006_custody_handshakes'
down_revision: Union[str, None] = '0005_court_dossiers'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    if not insp.has_table('custody_transfers'):
        op.create_table(
            'custody_transfers',
            sa.Column('transfer_id', sa.Integer(), autoincrement=True, nullable=False),
            sa.Column('transfer_code', sa.String(length=64), nullable=False),
            sa.Column('report_id', sa.Integer(), nullable=False),
            sa.Column('source_custodian_id', sa.Integer(), nullable=False),
            sa.Column('destination_custodian_id', sa.Integer(), nullable=True),
            sa.Column('destination_station_id', sa.Integer(), nullable=True),
            sa.Column('destination_station_type', sa.String(length=30), nullable=True),
            sa.Column('initiated_by_id', sa.Integer(), nullable=False),
            sa.Column('token_hash', sa.String(length=64), nullable=False),
            sa.Column('nonce', sa.String(length=32), nullable=False),
            sa.Column('status', sa.String(length=30), server_default='PENDING', nullable=False),
            sa.Column('expected_sha256', sa.String(length=64), nullable=False),
            sa.Column('verified_sha256', sa.String(length=64), nullable=True),
            sa.Column('initiated_at', sa.DateTime(), server_default=sa.func.now(), nullable=False),
            sa.Column('expires_at', sa.DateTime(), nullable=False),
            sa.Column('completed_at', sa.DateTime(), nullable=True),
            sa.Column('rejection_reason', sa.String(length=500), nullable=True),
            sa.Column('notes', sa.String(length=500), nullable=True),
            sa.ForeignKeyConstraint(['report_id'], ['report.report_id'], ondelete='RESTRICT'),
            sa.ForeignKeyConstraint(['source_custodian_id'], ['login.login_id'], ondelete='RESTRICT'),
            sa.ForeignKeyConstraint(['destination_custodian_id'], ['login.login_id'], ondelete='SET NULL'),
            sa.ForeignKeyConstraint(['initiated_by_id'], ['login.login_id'], ondelete='RESTRICT'),
            sa.PrimaryKeyConstraint('transfer_id')
        )

    existing_indexes = insp.get_indexes('custody_transfers')
    existing_names = {ix['name'] for ix in existing_indexes if ix.get('name')}
    existing_cols = {tuple(ix.get('column_names') or ()) for ix in existing_indexes}

    index_specs = [
        ('ix_custody_transfers_transfer_code', ['transfer_code'], True),
        ('ix_custody_transfers_report_id', ['report_id'], False),
        ('ix_custody_transfers_source_custodian_id', ['source_custodian_id'], False),
        ('ix_custody_transfers_destination_custodian_id', ['destination_custodian_id'], False),
        ('ix_custody_transfers_destination_station_id', ['destination_station_id'], False),
        ('ix_custody_transfers_initiated_by_id', ['initiated_by_id'], False),
        ('ix_custody_transfers_token_hash', ['token_hash'], False),
        ('ix_custody_transfers_status', ['status'], False),
        ('ix_custody_transfers_expires_at', ['expires_at'], False),
        ('ix_custody_transfers_initiated_at', ['initiated_at'], False),
        ('ix_custody_transfers_report_status', ['report_id', 'status'], False),
    ]
    for ix_name, cols, unique in index_specs:
        if ix_name not in existing_names and tuple(cols) not in existing_cols:
            op.create_index(ix_name, 'custody_transfers', cols, unique=unique)


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if not insp.has_table('custody_transfers'):
        return

    existing_names = {ix['name'] for ix in insp.get_indexes('custody_transfers') if ix.get('name')}
    for ix_name in (
        'ix_custody_transfers_report_status',
        'ix_custody_transfers_initiated_at',
        'ix_custody_transfers_expires_at',
        'ix_custody_transfers_status',
        'ix_custody_transfers_token_hash',
        'ix_custody_transfers_initiated_by_id',
        'ix_custody_transfers_destination_station_id',
        'ix_custody_transfers_destination_custodian_id',
        'ix_custody_transfers_source_custodian_id',
        'ix_custody_transfers_report_id',
        'ix_custody_transfers_transfer_code',
    ):
        if ix_name in existing_names:
            op.drop_index(ix_name, table_name='custody_transfers')
    op.drop_table('custody_transfers')

