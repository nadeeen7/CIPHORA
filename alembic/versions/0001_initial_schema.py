"""initial_schema

Revision ID: 0001_initial_schema
Revises: 
Create Date: 2026-10-29 13:15:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '0001_initial_schema'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    # 1. Login table
    op.create_table(
        'login',
        sa.Column('login_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('user_name', sa.String(length=50), nullable=False),
        sa.Column('password', sa.String(length=255), nullable=False),
        sa.Column('type', sa.String(length=30), nullable=False),
        sa.Column('status', sa.String(length=30), server_default='approved', nullable=True),
        sa.Column('failed_attempts', sa.Integer(), server_default='0', nullable=True),
        sa.Column('locked_until', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('login_id'),
        sa.UniqueConstraint('user_name')
    )
    op.create_index(op.f('ix_login_user_name'), 'login', ['user_name'], unique=True)

    # 2. Police Station table
    op.create_table(
        'police_station',
        sa.Column('station_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('station_name', sa.String(length=100), nullable=False),
        sa.Column('place', sa.String(length=50), server_default='N/A', nullable=False),
        sa.Column('post', sa.String(length=50), server_default='N/A', nullable=False),
        sa.Column('pin', sa.Integer(), server_default='0', nullable=False),
        sa.Column('district', sa.String(length=50), server_default='N/A', nullable=False),
        sa.Column('state', sa.String(length=50), server_default='N/A', nullable=False),
        sa.Column('phone_no', sa.String(length=20), nullable=False),
        sa.Column('email_id', sa.String(length=100), nullable=False),
        sa.Column('login_id', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['login_id'], ['login.login_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('station_id')
    )

    # 3. Hospital table
    op.create_table(
        'hospital',
        sa.Column('hospital_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('place', sa.String(length=50), server_default='N/A', nullable=False),
        sa.Column('post', sa.String(length=50), server_default='N/A', nullable=False),
        sa.Column('pin', sa.Integer(), server_default='0', nullable=False),
        sa.Column('district', sa.String(length=60), server_default='N/A', nullable=False),
        sa.Column('state', sa.String(length=60), server_default='N/A', nullable=False),
        sa.Column('phone_no', sa.String(length=20), nullable=False),
        sa.Column('email_id', sa.String(length=100), nullable=False),
        sa.Column('login_id', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['login_id'], ['login.login_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('hospital_id')
    )

    # 4. Doctor table
    op.create_table(
        'doctor',
        sa.Column('doctor_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('photo', sa.String(length=255), server_default='', nullable=True),
        sa.Column('qualification', sa.String(length=100), server_default='N/A', nullable=True),
        sa.Column('experience', sa.String(length=50), server_default='0', nullable=True),
        sa.Column('dob', sa.Date(), nullable=True),
        sa.Column('place', sa.String(length=60), server_default='N/A', nullable=True),
        sa.Column('pin', sa.Integer(), server_default='0', nullable=True),
        sa.Column('post', sa.String(length=60), server_default='N/A', nullable=True),
        sa.Column('district', sa.String(length=60), server_default='N/A', nullable=True),
        sa.Column('state', sa.String(length=60), server_default='N/A', nullable=True),
        sa.Column('phone_no', sa.String(length=20), nullable=False),
        sa.Column('email_id', sa.String(length=100), nullable=False),
        sa.Column('department', sa.String(length=60), server_default='N/A', nullable=True),
        sa.Column('login_id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospital.hospital_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['login_id'], ['login.login_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('doctor_id')
    )

    # 5. Lab table
    op.create_table(
        'lab',
        sa.Column('lab_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=True),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('phone_no', sa.String(length=20), nullable=False),
        sa.Column('email_id', sa.String(length=100), nullable=False),
        sa.Column('login_id', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospital.hospital_id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['login_id'], ['login.login_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('lab_id')
    )

    # 6. Crime table
    op.create_table(
        'crime',
        sa.Column('crime_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('crime_type', sa.String(length=60), nullable=False),
        sa.Column('station_id', sa.Integer(), nullable=False),
        sa.Column('date_of_crime', sa.Date(), nullable=False),
        sa.Column('description', sa.String(length=500), nullable=False),
        sa.Column('fir_no', sa.String(length=50), nullable=False),
        sa.Column('venue_place', sa.String(length=60), nullable=False),
        sa.Column('venue_city', sa.String(length=60), nullable=False),
        sa.Column('venue_state', sa.String(length=60), nullable=False),
        sa.ForeignKeyConstraint(['station_id'], ['police_station.station_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('crime_id')
    )
    op.create_index(op.f('ix_crime_fir_no'), 'crime', ['fir_no'], unique=False)

    # 7. Forensic Report Request table
    op.create_table(
        'forensic_report_request',
        sa.Column('forensic_report_request_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('station_id', sa.Integer(), nullable=False),
        sa.Column('crime_id', sa.Integer(), nullable=False),
        sa.Column('hospital_id', sa.Integer(), nullable=False),
        sa.Column('status', sa.String(length=30), server_default='pending', nullable=True),
        sa.ForeignKeyConstraint(['crime_id'], ['crime.crime_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['hospital_id'], ['hospital.hospital_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['station_id'], ['police_station.station_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('forensic_report_request_id')
    )

    # 8. HospLabAllocation table
    op.create_table(
        'hosplaballocation',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('case_id', sa.Integer(), nullable=False),
        sa.Column('lab_id', sa.Integer(), nullable=False),
        sa.Column('status', sa.String(length=30), server_default='allocated', nullable=True),
        sa.ForeignKeyConstraint(['case_id'], ['crime.crime_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['lab_id'], ['lab.lab_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )

    # 9. Report (Evidence) table with SHA-256 and transaction references
    op.create_table(
        'report',
        sa.Column('report_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('crime_id', sa.Integer(), nullable=False),
        sa.Column('lab_id', sa.Integer(), nullable=False),
        sa.Column('file_name', sa.String(length=255), nullable=False),
        sa.Column('status', sa.String(length=30), server_default='pending', nullable=False),
        sa.Column('sha256_hash', sa.String(length=64), nullable=True),
        sa.Column('md5_hash', sa.String(length=32), nullable=True),
        sa.Column('blockchain_tx_hash', sa.String(length=66), nullable=True),
        sa.Column('blockchain_status', sa.String(length=30), server_default='pending', nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['crime_id'], ['crime.crime_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['lab_id'], ['lab.lab_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('report_id')
    )
    op.create_index(op.f('ix_report_sha256_hash'), 'report', ['sha256_hash'], unique=False)
    op.create_index(op.f('ix_report_blockchain_tx_hash'), 'report', ['blockchain_tx_hash'], unique=False)

    # 10. Allocated Report table
    op.create_table(
        'allocated_report',
        sa.Column('allocated_report_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('doctor_id', sa.Integer(), nullable=False),
        sa.Column('report_id', sa.Integer(), nullable=False),
        sa.Column('allocated_date', sa.Date(), nullable=False),
        sa.Column('status', sa.String(length=30), server_default='pending', nullable=False),
        sa.ForeignKeyConstraint(['doctor_id'], ['doctor.doctor_id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['report_id'], ['report.report_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('allocated_report_id')
    )

    # 11. Reports Verified table
    op.create_table(
        'reports_verified',
        sa.Column('reports_verified_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('allocate_report_id', sa.Integer(), nullable=False),
        sa.Column('status', sa.String(length=100), nullable=False),
        sa.Column('verified_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['allocate_report_id'], ['allocated_report.allocated_report_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('reports_verified_id')
    )

    # 12. Audit Logs table
    op.create_table(
        'audit_logs',
        sa.Column('log_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('login_id', sa.Integer(), nullable=True),
        sa.Column('action', sa.String(length=255), nullable=False),
        sa.Column('ip_address', sa.String(length=45), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['login_id'], ['login.login_id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('log_id')
    )

    # 13. Notifications table
    op.create_table(
        'notifications',
        sa.Column('notification_id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('login_id', sa.Integer(), nullable=False),
        sa.Column('message', sa.String(length=255), nullable=False),
        sa.Column('is_read', sa.Boolean(), server_default='0', nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['login_id'], ['login.login_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('notification_id')
    )

    # 14. Sessions table
    op.create_table(
        'sessions',
        sa.Column('session_id', sa.String(length=255), nullable=False),
        sa.Column('login_id', sa.Integer(), nullable=False),
        sa.Column('token', sa.Text(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['login_id'], ['login.login_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('session_id')
    )


def downgrade() -> None:
    op.drop_table('sessions')
    op.drop_table('notifications')
    op.drop_table('audit_logs')
    op.drop_table('reports_verified')
    op.drop_table('allocated_report')
    op.drop_index(op.f('ix_report_blockchain_tx_hash'), table_name='report')
    op.drop_index(op.f('ix_report_sha256_hash'), table_name='report')
    op.drop_table('report')
    op.drop_table('hosplaballocation')
    op.drop_table('forensic_report_request')
    op.drop_index(op.f('ix_crime_fir_no'), table_name='crime')
    op.drop_table('crime')
    op.drop_table('lab')
    op.drop_table('doctor')
    op.drop_table('hospital')
    op.drop_table('police_station')
    op.drop_index(op.f('ix_login_user_name'), table_name='login')
    op.drop_table('login')

