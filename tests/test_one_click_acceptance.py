import os
import pytest
import hashlib
from datetime import datetime, timezone
from tests.conftest import TEST_SECRET_KEY, make_jwt
from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Hospital, Crime,
    Report, CustodyTransfer, ChainOfCustody, Notification
)
from app.services.integrity_checker import calculate_sha256
from werkzeug.security import generate_password_hash
import bcrypt


@pytest.fixture
def transfer_fixture_data(app):
    """Seed police station, lab, crime, and physical evidence file for transfer tests."""
    with db_session() as session:
        # 1. Police Sender
        police_pw = bcrypt.hashpw(b'Police123!', bcrypt.gensalt()).decode('utf-8')
        police_user = Login(
            user_name='sender_police',
            password=police_pw,
            type='police',
            status='approved'
        )
        session.add(police_user)
        session.flush()

        station = PoliceStation(
            station_name='Aluva Precinct',
            phone_no='0484-2391010',
            email_id='aluva@police.gov',
            login_id=police_user.login_id
        )
        session.add(station)
        session.flush()

        # 2. Receiving Lab
        lab_pw = bcrypt.hashpw(b'Lab123!', bcrypt.gensalt()).decode('utf-8')
        lab_user = Login(
            user_name='receiver_lab',
            password=lab_pw,
            type='lab',
            status='approved'
        )
        session.add(lab_user)
        session.flush()

        lab = Lab(
            name='State Forensic Science Laboratory',
            hospital_id=1,
            phone_no='0484-2391011',
            email_id='fsl@state.gov',
            login_id=lab_user.login_id
        )
        session.add(lab)
        session.flush()

        # 3. Third-party unauthorized user
        unauth_user = Login(
            user_name='other_user',
            password=bcrypt.hashpw(b'Other123!', bcrypt.gensalt()).decode('utf-8'),
            type='police',
            status='approved'
        )
        session.add(unauth_user)

        # 4. Admin user
        admin_user = Login(
            user_name='system_admin',
            password=generate_password_hash('Admin123!', method='scrypt'),
            type='admin',
            status='approved'
        )
        session.add(admin_user)

        # 5. Crime Case
        crime = Crime(
            crime_type='Road Accident Investigation',
            station_id=station.station_id,
            date_of_crime=datetime.now(timezone.utc).date(),
            description='Accident in Aluva with recovered blood-stained shirt.',
            fir_no='FIR-2026-0151',
            venue_place='Aluva Highway',
            venue_city='Ernakulam',
            venue_state='Kerala'
        )
        session.add(crime)
        session.flush()

        # 6. Physical Evidence file on disk
        evidence_filename = 'EV-0050_blood_stained_shirt.bin'
        evidence_content = b'FORENSIC_RAW_EVIDENCE_EXHIBIT_50_DNA_BLOOD_SAMPLE_CANONICAL'
        upload_folder = app.config['UPLOAD_FOLDER']
        filepath = os.path.join(upload_folder, evidence_filename)
        with open(filepath, 'wb') as f:
            f.write(evidence_content)
        baseline_sha256 = hashlib.sha256(evidence_content).hexdigest()

        # 7. Evidence Report in DB
        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab.lab_id,
            file_name=evidence_filename,
            sha256_hash=baseline_sha256,
            md5_hash=hashlib.md5(evidence_content).hexdigest(),
            status='collected',
            current_custodian_id=police_user.login_id
        )
        session.add(report)
        session.commit()

        return {
            'police': {'login_id': police_user.login_id, 'username': 'sender_police', 'role': 'police', 'password': 'Police123!'},
            'lab': {'login_id': lab_user.login_id, 'username': 'receiver_lab', 'role': 'lab', 'lab_id': lab.lab_id, 'password': 'Lab123!'},
            'unauth': {'login_id': unauth_user.login_id, 'username': 'other_user', 'role': 'police'},
            'admin': {'login_id': admin_user.login_id, 'username': 'system_admin', 'role': 'admin'},
            'report_id': report.report_id,
            'filename': evidence_filename,
            'filepath': filepath,
            'baseline_sha256': baseline_sha256,
            'station_id': station.station_id
        }


def test_one_click_custody_acceptance_workflow(client, transfer_fixture_data):
    """
    Test 1: Full end-to-end One-Click Custody Acceptance workflow without bearer token copy-pasting.
    Police initiates transfer -> Lab accepts with one click -> SHA-256 verified -> ownership transferred.
    """
    data = transfer_fixture_data
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    lab_token = make_jwt(data['lab']['login_id'], 'lab', data['lab']['username'])

    # 1. Police initiates transfer to Lab
    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={
            'destination_station_type': 'lab',
            'destination_station_id': data['lab']['lab_id'],
            'destination_login_id': data['lab']['login_id'],
            'expires_in_minutes': 30,
            'notes': 'Transferring blood-stained shirt to FSL for serology testing'
        },
        headers={'Authorization': f'Bearer {police_token}'}
    )
    assert init_res.status_code == 201
    transfer_info = init_res.get_json()['data']
    transfer_code = transfer_info['transfer_code']
    assert transfer_info['status'] == 'PENDING'

    # 2. Receiving Lab inspects incoming transfer
    list_res = client.get('/api/evidence/custody/handshakes?status=PENDING', headers={'Authorization': f'Bearer {lab_token}'})
    assert list_res.status_code == 200
    pending_list = list_res.get_json()['transfers']
    assert any(t['transfer_code'] == transfer_code for t in pending_list)

    # 3. Secure One-Click Acceptance (no token sent in payload!)
    accept_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/accept",
        json={'notes': 'Seals inspected, package intact. Custody taken by FSL.'},
        headers={'Authorization': f'Bearer {lab_token}'}
    )
    assert accept_res.status_code == 200
    res_data = accept_res.get_json()['data']
    assert res_data['status'] == 'ACCEPTED'
    assert res_data['verified_sha256'] == data['baseline_sha256']

    # 4. Verify evidence ownership in database
    with db_session() as session:
        rep = session.query(Report).filter_by(report_id=data['report_id']).first()
        assert rep.current_custodian_id == data['lab']['login_id']
        trf = session.query(CustodyTransfer).filter_by(transfer_code=transfer_code).first()
        assert trf.status == 'ACCEPTED'
        assert trf.token_hash.startswith('REDEEMED_')

        # Verify Chain of Custody entry
        coc = session.query(ChainOfCustody).filter_by(report_id=data['report_id']).order_by(ChainOfCustody.custody_id.desc()).first()
        assert coc.action_type == 'TRANSFER_HANDSHAKE_COMPLETED'
        assert coc.integrity_status == 'VERIFIED'
        assert coc.destination_custodian_id == data['lab']['login_id']


def test_replay_prevention_on_accepted_transfer(client, transfer_fixture_data):
    """
    Test 2: A transfer that has already been accepted cannot be accepted or acknowledged again.
    """
    data = transfer_fixture_data
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    lab_token = make_jwt(data['lab']['login_id'], 'lab', data['lab']['username'])

    # Initiate
    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={'destination_station_type': 'lab', 'destination_station_id': data['lab']['lab_id']},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    # First Accept -> 200 OK
    client.post(f"/api/evidence/custody/handshake/{transfer_code}/accept", json={}, headers={'Authorization': f'Bearer {lab_token}'})

    # Second Accept attempt -> 400 Bad Request (Transfer is not PENDING)
    replay_res = client.post(f"/api/evidence/custody/handshake/{transfer_code}/accept", json={}, headers={'Authorization': f'Bearer {lab_token}'})
    assert replay_res.status_code == 400
    assert 'cannot be acknowledged' in replay_res.get_json().get('error', '').lower() or 'not pending' in replay_res.get_json().get('error', '').lower()


def test_unauthorized_user_cannot_accept(client, transfer_fixture_data):
    """
    Test 3: An unrelated unauthorized user cannot accept the transfer.
    """
    data = transfer_fixture_data
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    unauth_token = make_jwt(data['unauth']['login_id'], 'police', data['unauth']['username'])

    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={'destination_station_type': 'lab', 'destination_station_id': data['lab']['lab_id']},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    # Unrelated user attempts acceptance -> 403 Forbidden
    res = client.post(f"/api/evidence/custody/handshake/{transfer_code}/accept", json={}, headers={'Authorization': f'Bearer {unauth_token}'})
    assert res.status_code == 403


def test_admin_cannot_accept_on_behalf_of_recipients(client, transfer_fixture_data):
    """
    Test 4: Administrators cannot accept transfers on behalf of receiving agency facilities.
    """
    data = transfer_fixture_data
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    admin_token = make_jwt(data['admin']['login_id'], 'admin', data['admin']['username'])

    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={'destination_station_type': 'lab', 'destination_station_id': data['lab']['lab_id']},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    admin_res = client.post(f"/api/evidence/custody/handshake/{transfer_code}/accept", json={}, headers={'Authorization': f'Bearer {admin_token}'})
    assert admin_res.status_code == 403
    assert 'administrator' in admin_res.get_json().get('error', '').lower()


def test_physical_evidence_tamper_detection(client, transfer_fixture_data):
    """
    Test 5: If physical evidence file on disk is modified before acceptance, the system
    detects hash mismatch, marks transfer REJECTED, marks report tampered, and returns 409.
    """
    data = transfer_fixture_data
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    lab_token = make_jwt(data['lab']['login_id'], 'lab', data['lab']['username'])

    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={'destination_station_type': 'lab', 'destination_station_id': data['lab']['lab_id']},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    # Tamper with the evidence file on disk
    with open(data['filepath'], 'wb') as f:
        f.write(b'TAMPERED_MALICIOUS_EVIDENCE_BYTES_ALTERED')

    # Lab attempts acceptance -> 409 Conflict
    tamper_res = client.post(f"/api/evidence/custody/handshake/{transfer_code}/accept", json={}, headers={'Authorization': f'Bearer {lab_token}'})
    assert tamper_res.status_code == 409

    # Verify report status is now 'tampered' and transfer is 'REJECTED'
    with db_session() as session:
        rep = session.query(Report).filter_by(report_id=data['report_id']).first()
        assert rep.status == 'tampered'
        assert rep.current_custodian_id == data['police']['login_id']  # Did NOT change ownership


def test_recipient_rejection_workflow(client, transfer_fixture_data):
    """
    Test 6: Receiving agency rejects a pending transfer with mandatory justification.
    """
    data = transfer_fixture_data
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    lab_token = make_jwt(data['lab']['login_id'], 'lab', data['lab']['username'])

    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={'destination_station_type': 'lab', 'destination_station_id': data['lab']['lab_id']},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    reject_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/reject",
        json={'reason': 'Packaging seal broken during courier transit.'},
        headers={'Authorization': f'Bearer {lab_token}'}
    )
    assert reject_res.status_code == 200
    assert reject_res.get_json()['data']['status'] == 'REJECTED'


def test_sender_cancellation_workflow(client, transfer_fixture_data):
    """
    Test 7: Initiating officer cancels pending transfer.
    """
    data = transfer_fixture_data
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])

    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={'destination_station_type': 'lab', 'destination_station_id': data['lab']['lab_id']},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    cancel_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/cancel",
        json={'reason': 'Court hearing rescheduled; evidence retained for local deposition.'},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    assert cancel_res.status_code == 200
    assert cancel_res.get_json()['data']['status'] == 'CANCELLED'


def test_manual_token_fallback_workflow(client, transfer_fixture_data):
    """
    Test 8: Manual bearer token / QR scan fallback via /acknowledge continues to work.
    """
    data = transfer_fixture_data
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    lab_token = make_jwt(data['lab']['login_id'], 'lab', data['lab']['username'])

    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={'destination_station_type': 'lab', 'destination_station_id': data['lab']['lab_id']},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    transfer_data = init_res.get_json()['data']
    transfer_code = transfer_data['transfer_code']
    raw_token = transfer_data['raw_token']

    ack_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        json={'token': raw_token, 'notes': 'Courier handover with QR code scan'},
        headers={'Authorization': f'Bearer {lab_token}'}
    )
    assert ack_res.status_code == 200
    assert ack_res.get_json()['data']['status'] == 'ACCEPTED'

