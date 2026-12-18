import pytest
from datetime import datetime, date
from app.database import db_session
from app.models import (
    Login, PoliceStation, Hospital, Doctor, Lab, Crime,
    Report, AllocatedReport, ReportVerified, AuditLog, Notification
)

class TestDatabaseModels:
    """Tests for SQLAlchemy 2.x models, constraints, and relationships."""

    def test_login_and_police_relationship(self, app):
        """Test Login to PoliceStation 1-to-1 relationship."""
        with db_session() as session:
            login = Login(user_name='station_sgt', password='hash', type='police', status='approved')
            session.add(login)
            session.flush()

            station = PoliceStation(
                station_name='West End Station',
                phone_no='555-9988',
                email_id='west@police.gov',
                login_id=login.login_id
            )
            session.add(station)
            session.commit()

            assert station.station_id is not None
            assert station.login.user_name == 'station_sgt'
            assert login.police_station.station_name == 'West End Station'

    def test_evidence_report_persists_sha256_independently(self, app, seed_users):
        """Verify Report model persists SHA-256 and MD5 hashes independently of blockchain."""
        dummy_sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        dummy_md5 = 'd41d8cd98f00b204e9800998ecf8427e'

        with db_session() as session:
            report = Report(
                crime_id=seed_users['crime_id'],
                lab_id=seed_users['lab_id'],
                file_name='20261029_forensic_dump.bin',
                status='pending',
                sha256_hash=dummy_sha256,
                md5_hash=dummy_md5,
                blockchain_tx_hash=None,
                blockchain_status='pending'
            )
            session.add(report)
            session.commit()

            report_id = report.report_id

        # Query back in a clean session
        with db_session() as session:
            saved = session.get(Report, report_id)
            assert saved is not None
            assert saved.sha256_hash == dummy_sha256
            assert saved.md5_hash == dummy_md5
            assert saved.blockchain_tx_hash is None
            assert saved.blockchain_status == 'pending'
            assert saved.crime.fir_no == 'FIR-2026-9081'

    def test_separate_blockchain_reference_storage(self, app, seed_users):
        """Verify transaction reference can be updated without touching evidence hash."""
        dummy_sha256 = 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
        tx_hash = '0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef'

        with db_session() as session:
            report = Report(
                crime_id=seed_users['crime_id'],
                lab_id=seed_users['lab_id'],
                file_name='report_test.pdf',
                status='verified',
                sha256_hash=dummy_sha256,
                blockchain_tx_hash=tx_hash,
                blockchain_status='confirmed'
            )
            session.add(report)
            session.commit()

            assert report.sha256_hash == dummy_sha256
            assert report.blockchain_tx_hash == tx_hash
            assert report.blockchain_status == 'confirmed'

    def test_cascade_delete_crime_removes_reports(self, app, seed_users):
        """Verify relational cascade constraints."""
        with db_session() as session:
            crime = session.get(Crime, seed_users['crime_id'])
            report = Report(
                crime_id=crime.crime_id,
                lab_id=seed_users['lab_id'],
                file_name='cascade_test.pdf',
                status='pending',
                sha256_hash='0'*64
            )
            session.add(report)
            session.commit()
            rep_id = report.report_id

            session.delete(crime)
            session.commit()

        with db_session() as session:
            assert session.get(Report, rep_id) is None

