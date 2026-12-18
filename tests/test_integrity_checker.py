import os
import hashlib
import pytest
from app.database import db_session
from app.models import (
    Report, Notification, AuditLog, ChainOfCustody
)
from app.services.integrity_checker import IntegrityChecker, calculate_sha256, is_safe_path
from tests.conftest import make_jwt

@pytest.fixture
def checker_setup(app, seed_users):
    """Seed reports with valid files, tampered file, and missing file."""
    upload_dir = app.config['UPLOAD_FOLDER']

    with db_session() as session:
        # 1. Valid report & file
        valid_content = b"GENUINE EVIDENCE FILE #1 - INTACT SHA256"
        valid_hash = hashlib.sha256(valid_content).hexdigest()
        valid_file = "valid_evidence.dat"
        with open(os.path.join(upload_dir, valid_file), 'wb') as f:
            f.write(valid_content)

        rep_valid = Report(
            crime_id=seed_users['crime_id'],
            lab_id=seed_users['lab_id'],
            file_name=valid_file,
            status='pending',
            sha256_hash=valid_hash,
            md5_hash=hashlib.md5(valid_content).hexdigest(),
            current_custodian_id=seed_users['lab_login_id']
        )
        session.add(rep_valid)

        # 2. Tampered report & file
        orig_content = b"ORIGINAL INTEGRITY HASH TARGET"
        tampered_content = b"UNAUTHORIZED INJECTION TAMPER CONTENT"
        tampered_orig_hash = hashlib.sha256(orig_content).hexdigest()
        tampered_file = "tampered_evidence.dat"
        # Write tampered content directly to disk
        with open(os.path.join(upload_dir, tampered_file), 'wb') as f:
            f.write(tampered_content)

        rep_tampered = Report(
            crime_id=seed_users['crime_id'],
            lab_id=seed_users['lab_id'],
            file_name=tampered_file,
            status='pending',
            sha256_hash=tampered_orig_hash,  # Baseline is orig_content!
            current_custodian_id=seed_users['lab_login_id']
        )
        session.add(rep_tampered)

        # 3. Missing file report
        missing_file = "non_existent_file.dat"
        rep_missing = Report(
            crime_id=seed_users['crime_id'],
            lab_id=seed_users['lab_id'],
            file_name=missing_file,
            status='pending',
            sha256_hash='0' * 64,
            current_custodian_id=seed_users['lab_login_id']
        )
        session.add(rep_missing)
        session.commit()

        return {
            'upload_dir': upload_dir,
            'valid_id': rep_valid.report_id,
            'valid_hash': valid_hash,
            'tampered_id': rep_tampered.report_id,
            'tampered_orig_hash': tampered_orig_hash,
            'missing_id': rep_missing.report_id,
            'admin_id': seed_users['approved_admin_id']
        }


class TestIntegrityCheckerService:

    def test_path_safety_utility(self):
        """is_safe_path prevents relative and absolute directory traversal attacks."""
        base = os.path.abspath("app/static/uploads")
        assert is_safe_path(base, "report1.pdf") is True
        assert is_safe_path(base, "subfolder/report2.pdf") is True
        assert is_safe_path(base, "../../../secret.txt") is False
        assert is_safe_path(base, "..\\..\\windows\\system32") is False

    def test_calculate_sha256_accuracy(self, tmp_path):
        """calculate_sha256 processes files in chunks accurately."""
        sample_file = tmp_path / "test.bin"
        data = b"CIPHORA FORENSICS TRACE TEST" * 5000
        sample_file.write_bytes(data)

        expected = hashlib.sha256(data).hexdigest()
        assert calculate_sha256(str(sample_file)) == expected

    def test_checker_batch_audit_and_tamper_detection(self, checker_setup):
        """
        IntegrityChecker detects intact, tampered, and missing files across the database,
        recording alerts and preserving the baseline hash.
        """
        checker = IntegrityChecker(storage_dir=checker_setup['upload_dir'])
        summary = checker.run_audit()

        assert summary['scanned'] >= 3
        assert summary['verified'] >= 1
        assert summary['tampered'] >= 1
        assert summary['missing'] >= 1

        # Check DB state after audit
        with db_session() as session:
            # 1. Tampered report
            rep_tampered = session.query(Report).filter_by(report_id=checker_setup['tampered_id']).first()
            assert rep_tampered.status == 'tampered'
            assert rep_tampered.sha256_hash == checker_setup['tampered_orig_hash']  # NEVER OVERWRITTEN!

            # Chain of custody tamper entry
            coc_tamper = session.query(ChainOfCustody).filter_by(
                report_id=checker_setup['tampered_id'],
                action_type='TAMPER_DETECTED'
            ).first()
            assert coc_tamper is not None
            assert coc_tamper.integrity_status == 'COMPROMISED'

            # 2. Missing report
            rep_missing = session.query(Report).filter_by(report_id=checker_setup['missing_id']).first()
            assert rep_missing.status == 'missing'

    def test_alert_deduplication(self, checker_setup):
        """
        Subsequent audit scans do not create duplicate alert storms for already-flagged files.
        """
        checker = IntegrityChecker(storage_dir=checker_setup['upload_dir'])

        # First scan
        checker.run_audit()

        with db_session() as session:
            initial_coc_count = session.query(ChainOfCustody).filter_by(
                report_id=checker_setup['tampered_id'],
                action_type='TAMPER_DETECTED'
            ).count()

        # Second scan
        checker.run_audit()

        with db_session() as session:
            subsequent_coc_count = session.query(ChainOfCustody).filter_by(
                report_id=checker_setup['tampered_id'],
                action_type='TAMPER_DETECTED'
            ).count()

            # Count must NOT double
            assert subsequent_coc_count == initial_coc_count

    def test_admin_api_triggers_integrity_check(self, client, checker_setup):
        """Admin can trigger on-demand integrity audit via POST /api/admin/integrity-check."""
        token = make_jwt(checker_setup['admin_id'], 'admin', 'superadmin')
        res = client.post('/api/admin/integrity-check', headers={'Authorization': f"Bearer {token}"})

        assert res.status_code == 200
        data = res.get_json()
        assert 'summary' in data
        assert data['summary']['scanned'] >= 3
        assert 'tampered' in data['summary']
        assert 'missing' in data['summary']

