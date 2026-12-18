"""custody_recovery_requests

Revision ID: 0010_custody_recovery_requests
Revises: 0009_user_management_hardening
Create Date: 2026-12-11 15:40:00.000000

Brings the `custody_recovery_requests` schema (defined in app/models/custody.py)
under versioned Alembic migrations cleanly and idempotently so fresh Alembic
databases (and future upgrades on existing databases where runtime provisioning
already created the table) reconcile without duplicating structures or losing rows.
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '0010_custody_recovery_requests'
down_revision: Union[str, None] = '0009_user_management_hardening'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_RECOVERY_INDEXES = (
    ('ix_custody_recovery_requests_original_transfer_id', ['original_transfer_id']),
    ('ix_custody_recovery_requests_original_transfer_code', ['original_transfer_code']),
    ('ix_custody_recovery_requests_report_id', ['report_id']),
    ('ix_custody_recovery_requests_requesting_officer_id', ['requesting_officer_id']),
    ('ix_custody_recovery_requests_status', ['status']),
    ('ix_custody_recovery_requests_created_at', ['created_at']),
)


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    if not insp.has_table('custody_recovery_requests'):
        op.create_table(
            'custody_recovery_requests',
            sa.Column('request_id', sa.Integer(), autoincrement=True, nullable=False),
            sa.Column('original_transfer_id', sa.Integer(), nullable=False),
            sa.Column('original_transfer_code', sa.String(length=64), nullable=False),
            sa.Column('report_id', sa.Integer(), nullable=False),
            sa.Column('fir_no', sa.String(length=64), nullable=True),
            sa.Column('evidence_name', sa.String(length=255), nullable=True),
            sa.Column('requesting_officer_id', sa.Integer(), nullable=False),
            sa.Column('original_cancellation_reason', sa.String(length=500), nullable=True),
            sa.Column('recovery_reason', sa.String(length=1000), nullable=False),
            sa.Column('intended_destination_agency', sa.String(length=255), nullable=True),
            sa.Column('intended_destination_station_id', sa.Integer(), nullable=True),
            sa.Column('intended_destination_station_type', sa.String(length=30), nullable=True),
            sa.Column('intended_recipient_id', sa.Integer(), nullable=True),
            sa.Column('notes', sa.String(length=1000), nullable=True),
            sa.Column('status', sa.String(length=30), server_default='PENDING_ADMIN_REVIEW', nullable=False),
            sa.Column('admin_notes', sa.String(length=1000), nullable=True),
            sa.Column('reviewed_by_id', sa.Integer(), nullable=True),
            sa.Column('created_at', sa.DateTime(), server_default=sa.func.now(), nullable=False),
            sa.Column('reviewed_at', sa.DateTime(), nullable=True),
            sa.Column('replacement_transfer_id', sa.Integer(), nullable=True),
            sa.Column('replacement_transfer_code', sa.String(length=64), nullable=True),
            sa.ForeignKeyConstraint(['original_transfer_id'], ['custody_transfers.transfer_id'], ondelete='RESTRICT'),
            sa.ForeignKeyConstraint(['report_id'], ['report.report_id'], ondelete='RESTRICT'),
            sa.ForeignKeyConstraint(['requesting_officer_id'], ['login.login_id'], ondelete='RESTRICT'),
            sa.ForeignKeyConstraint(['intended_recipient_id'], ['login.login_id'], ondelete='SET NULL'),
            sa.ForeignKeyConstraint(['reviewed_by_id'], ['login.login_id'], ondelete='SET NULL'),
            sa.ForeignKeyConstraint(['replacement_transfer_id'], ['custody_transfers.transfer_id'], ondelete='SET NULL'),
            sa.PrimaryKeyConstraint('request_id'),
        )

    existing_indexes = {ix['name'] for ix in insp.get_indexes('custody_recovery_requests') if ix.get('name')}
    for idx_name, idx_cols in _RECOVERY_INDEXES:
        if idx_name not in existing_indexes:
            op.create_index(idx_name, 'custody_recovery_requests', idx_cols)


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if not insp.has_table('custody_recovery_requests'):
        return

    row_count = bind.execute(sa.text("SELECT COUNT(*) FROM custody_recovery_requests")).scalar() or 0
    if row_count > 0:
        raise RuntimeError(
            f"Refusing destructive downgrade: custody_recovery_requests contains {row_count} record(s)."
        )

    existing_indexes = {ix['name'] for ix in insp.get_indexes('custody_recovery_requests') if ix.get('name')}
    for idx_name, _ in _RECOVERY_INDEXES:
        if idx_name in existing_indexes:
            op.drop_index(idx_name, table_name='custody_recovery_requests')
    op.drop_table('custody_recovery_requests')
