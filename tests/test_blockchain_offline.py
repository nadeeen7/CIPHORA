import os
import hashlib
import pytest
from unittest.mock import patch
from app.database import db_session
from app.models import Report, ChainOfCustody
from app.blockchain import BlockchainHelper
from tests.conftest import make_jwt

@pytest.fixture
def offline_setup(app, seed_users):
    """Seed report for offline resilience testing."""
    upload_dir = app.config['UPLOAD_FOLDER']

    with db_session() as session:
        content = b"OFFLINE EVIDENCE BUFFER - RESILIENCE TEST DATA"
        file_sha256 = hashlib.sha256(content).hexdigest()
        filename = "offline_evidence.bin"
        filepath = os.path.join(upload_dir, filename)
        with open(filepath, 'wb') as f:
            f.write(content)

        report = Report(
            crime_id=seed_users['crime_id'],
            lab_id=seed_users['lab_id'],
            file_name=filename,
            status='pending',
            sha256_hash=file_sha256,
            md5_hash=hashlib.md5(content).hexdigest(),
            current_custodian_id=seed_users['lab_login_id']
        )
        session.add(report)
        session.commit()

        return {
            'report_id': report.report_id,
            'filename': filename,
            'filepath': filepath,
            'content': content,
            'sha256': file_sha256,
            'lab_login_id': seed_users['lab_login_id'],
            'admin_id': seed_users['approved_admin_id']
        }


class TestBlockchainOfflineResilience:

    def test_tripartite_verify_when_blockchain_offline_does_not_flag_tamper(self, client, offline_setup):
        """
        CRITICAL SAFEGUARD:
        When blockchain RPC is offline/unreachable, verification must return offline_verified.
        Blockchain unavailability ALONE must NEVER be classified as tampering!
        """
        with patch.object(BlockchainHelper, 'is_connected', return_value=False):
            token = make_jwt(offline_setup['admin_id'], 'admin', 'superadmin')
            res = client.get(
                f"/api/evidence/{offline_setup['report_id']}/verify",
                headers={'Authorization': f"Bearer {token}"}
            )

            assert res.status_code == 200
            data = res.get_json()
            assert data['status'] == 'offline_verified'
            assert data['verified'] is True
            assert data['match'] is True
            assert data['tripartite_verification']['blockchain']['status'] == 'offline'
            assert data['tripartite_verification']['db_vs_chain']['status'] == 'BLOCKCHAIN_OFFLINE'

            # Ensure report status in DB remains pending or verified, NOT tampered
            with db_session() as session:
                rep = session.query(Report).filter_by(report_id=offline_setup['report_id']).first()
                assert rep.status != 'tampered'
                assert rep.sha256_hash == offline_setup['sha256']

    def test_anchor_evidence_route_handles_offline_gracefully(self, client, offline_setup):
        """POST /api/evidence/<id>/anchor returns 503 Service Unavailable when blockchain is offline."""
        with patch.object(BlockchainHelper, 'is_connected', return_value=False):
            token = make_jwt(offline_setup['lab_login_id'], 'lab', 'forensic_lab_1')
            res = client.post(
                f"/api/evidence/{offline_setup['report_id']}/anchor",
                headers={'Authorization': f"Bearer {token}"}
            )
            assert res.status_code == 503
            assert 'offline' in res.get_json()['error'].lower()

    def test_lab_store_blockchain_handles_offline_gracefully(self, client, offline_setup):
        """POST /api/lab/store-blockchain/<id> returns 503 when blockchain is offline."""
        with patch.object(BlockchainHelper, 'is_connected', return_value=False):
            token = make_jwt(offline_setup['lab_login_id'], 'lab', 'forensic_lab_1')
            res = client.post(
                f"/api/lab/store-blockchain/{offline_setup['report_id']}",
                headers={'Authorization': f"Bearer {token}"}
            )
            assert res.status_code == 503
            assert 'not connected' in res.get_json()['error'].lower()

    def test_admin_blockchain_status_when_offline(self, client, offline_setup):
        """GET /api/admin/blockchain/status returns connected: false when offline."""
        with patch.object(BlockchainHelper, 'is_connected', return_value=False):
            token = make_jwt(offline_setup['admin_id'], 'admin', 'superadmin')
            res = client.get(
                '/api/admin/blockchain/status',
                headers={'Authorization': f"Bearer {token}"}
            )
            assert res.status_code == 200
            assert res.get_json()['connected'] is False

