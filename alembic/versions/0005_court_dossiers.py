"""court_dossiers

Revision ID: 0005_court_dossiers
Revises: 0004_anomaly_detection
Create Date: 2026-10-31 18:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '0005_court_dossiers'
down_revision: Union[str, None] = '0004_anomaly_detection'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'forensic_dossiers',
        sa.Column('dossier_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('dossier_number', sa.String(length=100), nullable=False),
        sa.Column('report_id', sa.Integer(), nullable=False),
        sa.Column('crime_id', sa.Integer(), nullable=False),
        sa.Column('station_id', sa.Integer(), nullable=True),
        sa.Column('generated_by_id', sa.Integer(), nullable=True),
        sa.Column('issuing_officer_name', sa.String(length=100), nullable=True),
        sa.Column('generated_at', sa.DateTime(), server_default=sa.func.now(), nullable=False),
        sa.Column('manifest_version', sa.String(length=20), server_default='1.0', nullable=False),
        sa.Column('manifest_payload', sa.Text(), nullable=False),
        sa.Column('manifest_sha256', sa.String(length=64), nullable=False),
        sa.Column('pdf_sha256', sa.String(length=64), nullable=False),
        sa.Column('pdf_file_path', sa.String(length=255), nullable=True),
        sa.Column('signing_algorithm', sa.String(length=30), server_default='Ed25519', nullable=False),
        sa.Column('signing_key_id', sa.String(length=50), nullable=False),
        sa.Column('public_key_fingerprint', sa.String(length=64), nullable=True),
        sa.Column('signature_hex', sa.String(length=128), nullable=True),
        sa.Column('status', sa.String(length=30), server_default='ACTIVE', nullable=False),
        sa.Column('revoked_at', sa.DateTime(), nullable=True),
        sa.Column('revoked_by_id', sa.Integer(), nullable=True),
        sa.Column('revocation_reason', sa.Text(), nullable=True),
        sa.Column('superseded_by_id', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['report_id'], ['report.report_id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['crime_id'], ['crime.crime_id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['station_id'], ['police_station.station_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['generated_by_id'], ['login.login_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['revoked_by_id'], ['login.login_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['superseded_by_id'], ['forensic_dossiers.dossier_id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('dossier_id')
    )

    op.create_index('ix_forensic_dossiers_dossier_number', 'forensic_dossiers', ['dossier_number'], unique=True)
    op.create_index('ix_forensic_dossiers_report_id', 'forensic_dossiers', ['report_id'])
    op.create_index('ix_forensic_dossiers_crime_id', 'forensic_dossiers', ['crime_id'])
    op.create_index('ix_forensic_dossiers_station_id', 'forensic_dossiers', ['station_id'])
    op.create_index('ix_forensic_dossiers_generated_by_id', 'forensic_dossiers', ['generated_by_id'])
    op.create_index('ix_forensic_dossiers_generated_at', 'forensic_dossiers', ['generated_at'])
    op.create_index('ix_forensic_dossiers_manifest_sha256', 'forensic_dossiers', ['manifest_sha256'])
    op.create_index('ix_forensic_dossiers_pdf_sha256', 'forensic_dossiers', ['pdf_sha256'])
    op.create_index('ix_forensic_dossiers_status', 'forensic_dossiers', ['status'])
    op.create_index('ix_forensic_dossiers_station_status', 'forensic_dossiers', ['station_id', 'status'])
    op.create_index('ix_forensic_dossiers_crime_status', 'forensic_dossiers', ['crime_id', 'status'])
    op.create_index('ix_forensic_dossiers_report_status', 'forensic_dossiers', ['report_id', 'status'])


def downgrade() -> None:
    op.drop_index('ix_forensic_dossiers_report_status', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_crime_status', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_station_status', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_status', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_pdf_sha256', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_manifest_sha256', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_generated_at', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_generated_by_id', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_station_id', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_crime_id', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_report_id', table_name='forensic_dossiers', if_exists=True)
    op.drop_index('ix_forensic_dossiers_dossier_number', table_name='forensic_dossiers', if_exists=True)

    op.drop_table('forensic_dossiers')

