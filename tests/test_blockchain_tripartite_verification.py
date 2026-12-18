import os
import hashlib
import random
import time
import pytest
from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Crime, Report, ChainOfCustody
)
from app.blockchain import BlockchainHelper
from tests.conftest import make_jwt

@pytest.fixture
def tripartite_setup(app, seed_users):
    """Seed report record with physical file and anchor capability."""
    upload_dir = app.config['UPLOAD_FOLDER']
    unique_num = int(time.time() * 1000) % 900000 + random.randint(10000, 99999)

    with db_session() as session:
        content = f"CRITICAL FORENSIC EVIDENCE - TELEMETRY ANCHOR TEST {unique_num}".encode('utf-8')
        file_sha256 = hashlib.sha256(content).hexdigest()
        filename = f"anchor_telemetry_{unique_num}.bin"
        filepath = os.path.join(upload_dir, filename)
        with open(filepath, 'wb') as f:
            f.write(content)

        report = Report(
            report_id=unique_num,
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
            'police_login_id': seed_users['police_login_id'],
            'admin_id': seed_users['approved_admin_id']
        }


class TestBlockchainTripartiteVerification:

    def test_unanchored_local_only_verification(self, client, tripartite_setup):
        """Evidence valid locally but not yet anchored on-chain returns unanchored_local_only."""
        bc = BlockchainHelper()
        if not bc.is_connected():
            pytest.skip("Ganache is not running")

        token = make_jwt(tripartite_setup['admin_id'], 'admin', 'superadmin')
        res = client.get(
            f"/api/evidence/{tripartite_setup['report_id']}/verify",
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 200
        data = res.get_json()
        assert data['status'] == 'unanchored_local_only'
        assert data['verified'] is True
        assert data['match'] is True
        assert data['tripartite_verification']['db_vs_chain']['status'] == 'NOT_ANCHORED'

    def test_anchor_evidence_endpoint_success(self, client, tripartite_setup):
        """POST /api/evidence/<id>/anchor anchors evidence on-chain, updating DB and recording CoC event."""
        bc = BlockchainHelper()
        if not bc.is_connected():
            pytest.skip("Ganache is not running")

        token = make_jwt(tripartite_setup['lab_login_id'], 'lab', 'forensic_lab_1')
        res = client.post(
            f"/api/evidence/{tripartite_setup['report_id']}/anchor",
            headers={'Authorization': f"Bearer {token}"}
        )

        assert res.status_code == 200
        data = res.get_json()
        assert data['blockchain_status'] == 'confirmed'
        assert data['block_number'] is not None

        # Verify DB state
        with db_session() as session:
            rep = session.query(Report).filter_by(report_id=tripartite_setup['report_id']).first()
            assert rep.blockchain_status == 'confirmed'
            assert rep.blockchain_block_number == data['block_number']

            coc = session.query(ChainOfCustody).filter_by(
                report_id=tripartite_setup['report_id'],
                action_type='BLOCKCHAIN_ANCHORED'
            ).first()
            assert coc is not None
            assert coc.integrity_status == 'VERIFIED'

    def test_tripartite_verified_authentic(self, client, tripartite_setup):
        """When disk == DB baseline == on-chain hash, returns 200 with verified_authentic."""
        bc = BlockchainHelper()
        if not bc.is_connected():
            pytest.skip("Ganache is not running")

        # Anchor on-chain
        bc.anchor_evidence(tripartite_setup['report_id'], tripartite_setup['sha256'])

        token = make_jwt(tripartite_setup['admin_id'], 'admin', 'superadmin')
        res = client.get(
            f"/api/evidence/{tripartite_setup['report_id']}/verify",
            headers={'Authorization': f"Bearer {token}"}
        )

        assert res.status_code == 200
        data = res.get_json()
        assert data['status'] == 'verified_authentic'
        assert data['verified'] is True
        assert data['tripartite_verification']['db_vs_chain']['status'] == 'MATCH'
        assert data['tripartite_verification']['blockchain']['status'] == 'confirmed'

    def test_tripartite_file_tampered_denied_with_409(self, client, tripartite_setup):
        """When physical disk file is altered, verification returns 409 and flags file_tampered."""
        bc = BlockchainHelper()
        if bc.is_connected():
            bc.anchor_evidence(tripartite_setup['report_id'], tripartite_setup['sha256'])

        # Tamper the file on disk
        with open(tripartite_setup['filepath'], 'wb') as f:
            f.write(b"CORRUPTED CONTENT ALTERATION")

        token = make_jwt(tripartite_setup['admin_id'], 'admin', 'superadmin')
        res = client.get(
            f"/api/evidence/{tripartite_setup['report_id']}/verify",
            headers={'Authorization': f"Bearer {token}"}
        )

        assert res.status_code == 409
        data = res.get_json()
        assert data['status'] == 'file_tampered'
        assert data['verified'] is False
        assert data['match'] is False

        # Stored DB hash remains untouched
        with db_session() as session:
            rep = session.query(Report).filter_by(report_id=tripartite_setup['report_id']).first()
            assert rep.sha256_hash == tripartite_setup['sha256']

    def test_anchor_evidence_preflight_tamper_denial(self, client, tripartite_setup):
        """Cannot anchor an evidence file whose content does not match the database baseline hash."""
        # Tamper the file on disk
        with open(tripartite_setup['filepath'], 'wb') as f:
            f.write(b"TAMPERED FILE CONTENT BEFORE ANCHOR")

        token = make_jwt(tripartite_setup['lab_login_id'], 'lab', 'forensic_lab_1')
        res = client.post(
            f"/api/evidence/{tripartite_setup['report_id']}/anchor",
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 409
        assert 'integrity mismatch' in res.get_json()['error'].lower()

    def test_anchor_evidence_unauthorized_denied(self, client, tripartite_setup):
        """User without custodian or admin rights is forbidden (403) from anchoring evidence."""
        # Restore genuine file content
        with open(tripartite_setup['filepath'], 'wb') as f:
            f.write(tripartite_setup['content'])

        # Police officer who is not the custodian tries to anchor
        token = make_jwt(tripartite_setup['police_login_id'], 'police', 'officer_smith')
        res = client.post(
            f"/api/evidence/{tripartite_setup['report_id']}/anchor",
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 403
        assert 'Access denied' in res.get_json()['error']
