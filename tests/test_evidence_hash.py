import io
import os
import hashlib
import pytest
from tests.conftest import make_jwt
from app.api.lab import generate_sha256, generate_md5
from app.database import db_session
from app.models import Report

class TestEvidenceIntegrityAndHashing:
    """Tests for SHA-256 evidence integrity calculation and persistence."""

    def test_sha256_calculation_accuracy(self, tmp_path):
        """Test SHA-256 generator against known test vector."""
        test_file = tmp_path / "evidence_sample.raw"
        content = b"FORENSIC_EVIDENCE_PAYLOAD_CIPHORA_2026_TEST"
        test_file.write_bytes(content)

        expected_sha256 = hashlib.sha256(content).hexdigest()
        expected_md5 = hashlib.md5(content).hexdigest()

        calculated_sha256 = generate_sha256(str(test_file))
        calculated_md5 = generate_md5(str(test_file))

        assert calculated_sha256 == expected_sha256
        assert calculated_md5 == expected_md5
        assert len(calculated_sha256) == 64

    def test_tamper_detection_via_sha256(self, tmp_path):
        """Demonstrate that modifying even 1 byte completely changes the SHA-256 hash."""
        file_original = tmp_path / "original.txt"
        file_tampered = tmp_path / "tampered.txt"

        file_original.write_bytes(b"Original intact evidence record")
        file_tampered.write_bytes(b"Original intact evidence recore") # 1 character changed

        hash_original = generate_sha256(str(file_original))
        hash_tampered = generate_sha256(str(file_tampered))

        assert hash_original != hash_tampered

    def test_upload_report_persists_sha256_when_blockchain_offline(self, client, seed_users, monkeypatch):
        """CRITICAL TEST (SEC-CRIT-02):
        Verify that evidence upload persists SHA-256 hash in database even when blockchain is offline.
        """
        monkeypatch.setattr('app.blockchain.BlockchainHelper.is_connected', lambda self: False)
        lab_token = make_jwt(seed_users['lab_login_id'], 'lab', 'forensic_lab_1')
        
        file_content = b"%PDF-1.4 Digital Forensic Examination Report CIPHORA"
        data = {
            'crime_id': str(seed_users['crime_id']),
            'file': (io.BytesIO(file_content), 'forensic_report.pdf')
        }

        res = client.post(
            '/api/lab/upload-report',
            data=data,
            headers={'Authorization': f'Bearer {lab_token}'},
            content_type='multipart/form-data'
        )

        assert res.status_code == 201
        res_data = res.get_json()
        assert 'sha256' in res_data
        assert res_data['sha256'] == hashlib.sha256(file_content).hexdigest()
        assert res_data['blockchain_status'] in ('offline', 'failed') # Ganache is offline

        # Verify directly in database that sha256_hash was persisted
        report_id = res_data['report_id']
        with db_session() as session:
            saved_report = session.get(Report, report_id)
            assert saved_report is not None
            assert saved_report.sha256_hash == hashlib.sha256(file_content).hexdigest()
            assert saved_report.md5_hash == hashlib.md5(file_content).hexdigest()
            assert saved_report.blockchain_status in ('offline', 'failed')

