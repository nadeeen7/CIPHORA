"""anomaly_detection

Revision ID: 0004_anomaly_detection
Revises: 0003_blockchain_block_number
Create Date: 2026-10-30 17:45:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '0004_anomaly_detection'
down_revision: Union[str, None] = '0003_blockchain_block_number'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Create anomalies table
    op.create_table(
        'anomalies',
        sa.Column('anomaly_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('anomaly_type', sa.String(length=50), nullable=False),
        sa.Column('severity', sa.String(length=20), nullable=False),
        sa.Column('risk_score', sa.Float(), nullable=False, server_default='0.5'),
        sa.Column('status', sa.String(length=30), nullable=False, server_default='OPEN'),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('evidence_context', sa.Text(), nullable=True),
        sa.Column('fingerprint', sa.String(length=64), nullable=False),
        sa.Column('occurrence_count', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('actor_id', sa.Integer(), nullable=True),
        sa.Column('report_id', sa.Integer(), nullable=True),
        sa.Column('crime_id', sa.Integer(), nullable=True),
        sa.Column('detected_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.Column('last_occurred_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.Column('reviewed_by', sa.Integer(), nullable=True),
        sa.Column('reviewed_at', sa.DateTime(), nullable=True),
        sa.Column('resolution_notes', sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(['actor_id'], ['login.login_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['report_id'], ['report.report_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['crime_id'], ['crime.crime_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['reviewed_by'], ['login.login_id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('anomaly_id')
    )

    op.create_index('ix_anomalies_anomaly_type', 'anomalies', ['anomaly_type'])
    op.create_index('ix_anomalies_severity', 'anomalies', ['severity'])
    op.create_index('ix_anomalies_status', 'anomalies', ['status'])
    op.create_index('ix_anomalies_fingerprint', 'anomalies', ['fingerprint'])
    op.create_index('ix_anomalies_actor_id', 'anomalies', ['actor_id'])
    op.create_index('ix_anomalies_report_id', 'anomalies', ['report_id'])
    op.create_index('ix_anomalies_crime_id', 'anomalies', ['crime_id'])
    op.create_index('ix_anomalies_detected_at', 'anomalies', ['detected_at'])
    op.create_index('ix_anomalies_type_severity', 'anomalies', ['anomaly_type', 'severity'])
    op.create_index('ix_anomalies_status_detected', 'anomalies', ['status', 'detected_at'])
    op.create_index(
        'uq_anomalies_active_fingerprint',
        'anomalies',
        ['fingerprint'],
        unique=True,
        postgresql_where=sa.text("status IN ('OPEN', 'UNDER_REVIEW')")
    )

    # 2. Create anomaly_reviews table
    op.create_table(
        'anomaly_reviews',
        sa.Column('review_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('anomaly_id', sa.Integer(), nullable=False),
        sa.Column('reviewer_id', sa.Integer(), nullable=True),
        sa.Column('reviewer_name', sa.String(length=50), nullable=True),
        sa.Column('previous_status', sa.String(length=30), nullable=False),
        sa.Column('new_status', sa.String(length=30), nullable=False),
        sa.Column('review_notes', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['anomaly_id'], ['anomalies.anomaly_id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['reviewer_id'], ['login.login_id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('review_id')
    )

    op.create_index('ix_anomaly_reviews_anomaly_id', 'anomaly_reviews', ['anomaly_id'])
    op.create_index('ix_anomaly_reviews_reviewer_id', 'anomaly_reviews', ['reviewer_id'])


def downgrade() -> None:
    op.drop_index('ix_anomaly_reviews_reviewer_id', table_name='anomaly_reviews', if_exists=True)
    op.drop_index('ix_anomaly_reviews_anomaly_id', table_name='anomaly_reviews', if_exists=True)
    op.drop_table('anomaly_reviews')

    op.drop_index('uq_anomalies_active_fingerprint', table_name='anomalies', if_exists=True)
    op.drop_index('ix_anomalies_status_detected', table_name='anomalies', if_exists=True)
    op.drop_index('ix_anomalies_type_severity', table_name='anomalies', if_exists=True)
    op.drop_index('ix_anomalies_detected_at', table_name='anomalies', if_exists=True)
    op.drop_index('ix_anomalies_crime_id', table_name='anomalies', if_exists=True)
    op.drop_index('ix_anomalies_report_id', table_name='anomalies', if_exists=True)
    op.drop_index('ix_anomalies_actor_id', table_name='anomalies', if_exists=True)
    op.drop_index('ix_anomalies_fingerprint', table_name='anomalies', if_exists=True)
    op.drop_index('ix_anomalies_status', table_name='anomalies', if_exists=True)
    op.drop_index('ix_anomalies_severity', table_name='anomalies', if_exists=True)
    op.drop_index('ix_anomalies_anomaly_type', table_name='anomalies', if_exists=True)
    op.drop_table('anomalies')

