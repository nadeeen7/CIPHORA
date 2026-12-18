import os
import hashlib
import pytest
from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Crime, Report, ChainOfCustody
)
from tests.conftest import make_jwt

@pytest.fixture
def custody_setup(app, seed_users):
    """Seed evidence report with an initial custodian and registered recipient."""
    upload_dir = app.config['UPLOAD_FOLDER']

    with db_session() as session:
        # Create recipient police officer
        recipient_login = Login(
            user_name='detective_jones',
            password='Password123!',
            type='police',
            status='approved'
        )
        session.add(recipient_login)

        # Create unapproved user
        unapproved_login = Login(
            user_name='unverified_user',
            password='Password123!',
            type='police',
            status='pending'
        )
        session.add(unapproved_login)
        session.flush()

        # Create physical test file
        content = b"CHAIN OF CUSTODY EVIDENCE - DIGITAL HARD DRIVE IMAGE TRACE"
        file_sha256 = hashlib.sha256(content).hexdigest()
        filename = "hdd_image_trace.dd"
        filepath = os.path.join(upload_dir, filename)
        with open(filepath, 'wb') as f:
            f.write(content)

        # Create Report with initial custodian = Lab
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
        session.flush()

        # Initial collection event
        coc = ChainOfCustody(
            report_id=report.report_id,
            crime_id=seed_users['crime_id'],
            actor_id=seed_users['lab_login_id'],
            source_custodian_id=None,
            destination_custodian_id=seed_users['lab_login_id'],
            action_type='COLLECTION',
            transfer_status='COMPLETED',
            integrity_status='VERIFIED',
            notes="Initial evidence ingestion by Lab"
        )
        session.add(coc)
        session.commit()

        return {
            'report_id': report.report_id,
            'filename': filename,
            'filepath': filepath,
            'sha256': file_sha256,
            'lab_login_id': seed_users['lab_login_id'],
            'police_login_id': seed_users['police_login_id'],
            'recipient_login_id': recipient_login.login_id,
            'unapproved_login_id': unapproved_login.login_id,
            'admin_id': seed_users['approved_admin_id']
        }


class TestChainOfCustody:

    def test_get_custody_timeline(self, client, custody_setup):
        """Chronological custody history returns all events with actor and custodian metadata."""
        token = make_jwt(custody_setup['lab_login_id'], 'lab', 'forensic_lab_1')
        res = client.get(
            f"/api/evidence/{custody_setup['report_id']}/custody",
            headers={'Authorization': f"Bearer {token}"}
        )

        assert res.status_code == 200
        data = res.get_json()
        assert data['report_id'] == custody_setup['report_id']
        assert data['current_custodian']['login_id'] == custody_setup['lab_login_id']
        assert len(data['custody_events']) == 1
        assert data['custody_events'][0]['action_type'] == 'COLLECTION'
        assert data['custody_events'][0]['integrity_status'] == 'VERIFIED'

    def test_custodian_initiates_transfer(self, client, custody_setup):
        """Current custodian initiates transfer to an approved recipient."""
        token = make_jwt(custody_setup['lab_login_id'], 'lab', 'forensic_lab_1')
        payload = {
            'destination_login_id': custody_setup['recipient_login_id'],
            'notes': 'Transferring disk image to Detective Jones for forensic analysis'
        }
        res = client.post(
            f"/api/evidence/{custody_setup['report_id']}/custody/transfer",
            json=payload,
            headers={'Authorization': f"Bearer {token}"}
        )

        assert res.status_code == 201
        data = res.get_json()
        assert data['transfer_status'] == 'PENDING'

        # Check DB state
        with db_session() as session:
            pending = session.query(ChainOfCustody).filter_by(
                report_id=custody_setup['report_id'],
                transfer_status='PENDING'
            ).first()
            assert pending is not None
            assert pending.source_custodian_id == custody_setup['lab_login_id']
            assert pending.destination_custodian_id == custody_setup['recipient_login_id']

    def test_unauthorized_user_cannot_initiate_transfer(self, client, custody_setup):
        """User who is neither current custodian nor admin is denied (403) from initiating transfer."""
        token = make_jwt(custody_setup['police_login_id'], 'police', 'officer_smith')
        payload = {
            'destination_login_id': custody_setup['recipient_login_id'],
            'notes': 'Unauthorized transfer attempt'
        }
        res = client.post(
            f"/api/evidence/{custody_setup['report_id']}/custody/transfer",
            json=payload,
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 403
        assert 'Only the current custodian or an administrator' in res.get_json()['error']

    def test_transfer_to_unapproved_user_is_rejected(self, client, custody_setup):
        """Transfer initiation to pending/unapproved user is rejected (400)."""
        token = make_jwt(custody_setup['lab_login_id'], 'lab', 'forensic_lab_1')
        payload = {
            'destination_login_id': custody_setup['unapproved_login_id'],
            'notes': 'Transfer to unapproved user'
        }
        res = client.post(
            f"/api/evidence/{custody_setup['report_id']}/custody/transfer",
            json=payload,
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 400
        assert 'approved user' in res.get_json()['error']

    def test_recipient_accepts_custody_transfer(self, client, custody_setup):
        """Designated recipient accepts custody transfer, updating current custodian."""
        # 1. Initiate transfer
        lab_token = make_jwt(custody_setup['lab_login_id'], 'lab', 'forensic_lab_1')
        client.post(
            f"/api/evidence/{custody_setup['report_id']}/custody/transfer",
            json={'destination_login_id': custody_setup['recipient_login_id']},
            headers={'Authorization': f"Bearer {lab_token}"}
        )

        # 2. Recipient accepts transfer
        recipient_token = make_jwt(custody_setup['recipient_login_id'], 'police', 'detective_jones')
        res = client.post(
            f"/api/evidence/{custody_setup['report_id']}/custody/accept",
            headers={'Authorization': f"Bearer {recipient_token}"}
        )

        assert res.status_code == 200
        data = res.get_json()
        assert data['current_custodian_id'] == custody_setup['recipient_login_id']
        assert data['transfer_status'] == 'COMPLETED'

        # Verify DB: report current custodian is now recipient
        with db_session() as session:
            rep = session.query(Report).filter_by(report_id=custody_setup['report_id']).first()
            assert rep.current_custodian_id == custody_setup['recipient_login_id']

            events = session.query(ChainOfCustody).filter_by(
                report_id=custody_setup['report_id']
            ).order_by(ChainOfCustody.custody_id.asc()).all()
            assert len(events) == 3  # COLLECTION, TRANSFER_INITIATED (COMPLETED), TRANSFER_ACCEPTED
            assert events[-1].action_type == 'TRANSFER_ACCEPTED'
            assert events[-1].destination_custodian_id == custody_setup['recipient_login_id']

    def test_unauthorized_user_cannot_accept_transfer(self, client, custody_setup):
        """Third party user who is not the designated recipient cannot accept transfer."""
        # Initiate transfer to recipient_login_id
        lab_token = make_jwt(custody_setup['lab_login_id'], 'lab', 'forensic_lab_1')
        client.post(
            f"/api/evidence/{custody_setup['report_id']}/custody/transfer",
            json={'destination_login_id': custody_setup['recipient_login_id']},
            headers={'Authorization': f"Bearer {lab_token}"}
        )

        # Random officer tries to accept
        intruder_token = make_jwt(custody_setup['police_login_id'], 'police', 'officer_smith')
        res = client.post(
            f"/api/evidence/{custody_setup['report_id']}/custody/accept",
            headers={'Authorization': f"Bearer {intruder_token}"}
        )
        assert res.status_code == 403
        assert 'Only the designated recipient' in res.get_json()['error']

    def test_recipient_rejects_custody_transfer(self, client, custody_setup):
        """Designated recipient rejects transfer with reason; custodian remains unchanged."""
        lab_token = make_jwt(custody_setup['lab_login_id'], 'lab', 'forensic_lab_1')
        client.post(
            f"/api/evidence/{custody_setup['report_id']}/custody/transfer",
            json={'destination_login_id': custody_setup['recipient_login_id']},
            headers={'Authorization': f"Bearer {lab_token}"}
        )

        recipient_token = make_jwt(custody_setup['recipient_login_id'], 'police', 'detective_jones')
        res = client.post(
            f"/api/evidence/{custody_setup['report_id']}/custody/reject",
            json={'reason': 'Packaging seal compromised upon receipt inspection'},
            headers={'Authorization': f"Bearer {recipient_token}"}
        )

        assert res.status_code == 200
        assert res.get_json()['transfer_status'] == 'REJECTED'

        with db_session() as session:
            rep = session.query(Report).filter_by(report_id=custody_setup['report_id']).first()
            # Custodian must remain the original lab
            assert rep.current_custodian_id == custody_setup['lab_login_id']

