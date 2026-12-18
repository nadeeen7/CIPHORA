import os
import json
import pytest
import hashlib
from datetime import timedelta
from app.tz import utc_now_naive
from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Hospital, Crime,
    Report, CustodyTransfer, ChainOfCustody, Notification
)
from app.services.integrity_checker import calculate_sha256
import bcrypt
import jwt


from tests.conftest import TEST_SECRET_KEY, make_jwt


@pytest.fixture
def federation_auth_fixture(app):
    """Seed Police Station (police1), Lab (lab1), Hospital (hospital1), Crime, and Evidence file."""
    with db_session() as session:
        # 1. Police Sender (police1)
        police_pw = bcrypt.hashpw(b'Police123!', bcrypt.gensalt()).decode('utf-8')
        police_user = Login(
            user_name='police1',
            password=police_pw,
            type='police',
            status='approved'
        )
        session.add(police_user)
        session.flush()

        police_station = PoliceStation(
            station_name='Aluva Precinct',
            phone_no='0484-2391010',
            email_id='aluva@police.gov',
            login_id=police_user.login_id
        )
        session.add(police_station)
        session.flush()

        # 2. Receiving Laboratory (lab1)
        lab_pw = bcrypt.hashpw(b'Lab123!', bcrypt.gensalt()).decode('utf-8')
        lab_user = Login(
            user_name='lab1',
            password=lab_pw,
            type='lab',
            status='approved'
        )
        session.add(lab_user)
        session.flush()

        lab = Lab(
            name='Central Forensic Science Laboratory (Lab 1)',
            hospital_id=1,
            phone_no='0484-2391011',
            email_id='fsl@state.gov',
            login_id=lab_user.login_id
        )
        session.add(lab)
        session.flush()

        # 3. Third-Party Unrelated Hospital (hospital1)
        hosp_pw = bcrypt.hashpw(b'Hosp123!', bcrypt.gensalt()).decode('utf-8')
        hosp_user = Login(
            user_name='hospital1',
            password=hosp_pw,
            type='hospital',
            status='approved'
        )
        session.add(hosp_user)
        session.flush()

        hospital = Hospital(
            name='General Medical Center',
            place='Ernakulam',
            district='Ernakulam',
            state='Kerala',
            phone_no='0484-2391012',
            email_id='med@hospital.gov',
            login_id=hosp_user.login_id
        )
        session.add(hospital)
        session.flush()

        # 4. Crime & Case FIR
        crime = Crime(
            station_id=police_station.station_id,
            fir_no='FIR-2026-0151',
            crime_type='Road Accident Investigation',
            description='Seized evidence from road accident scene at Aluva junction.',
            date_of_crime=utc_now_naive().date(),
            venue_place='Aluva Highway',
            venue_city='Ernakulam',
            venue_state='Kerala'
        )
        session.add(crime)
        session.flush()

        # 5. Evidence file on disk with valid SHA-256 baseline
        evidence_content = b"BLOOD_STAINED_SHIRT_SAMPLE_EV0050_EXHIBIT_DATA_2026"
        baseline_sha256 = hashlib.sha256(evidence_content).hexdigest()
        evidence_filename = 'EV_0050_blood_shirt.bin'

        upload_dir = app.config['UPLOAD_FOLDER']
        os.makedirs(upload_dir, exist_ok=True)
        filepath = os.path.join(upload_dir, evidence_filename)
        with open(filepath, 'wb') as f:
            f.write(evidence_content)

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
            'police': {
                'login_id': police_user.login_id,
                'username': 'police1',
                'role': 'police',
                'station_id': police_station.station_id
            },
            'lab': {
                'login_id': lab_user.login_id,
                'username': 'lab1',
                'role': 'lab',
                'lab_id': lab.lab_id
            },
            'hospital': {
                'login_id': hosp_user.login_id,
                'username': 'hospital1',
                'role': 'hospital',
                'hospital_id': hospital.hospital_id
            },
            'report_id': report.report_id,
            'evidence_filename': evidence_filename,
            'baseline_sha256': baseline_sha256
        }


def test_police_initiates_transfer_visibility_and_self_accept_blocked(client, federation_auth_fixture):
    """
    Scenario steps 1-4 & 12:
    - police1 initiates EV-0050 transfer to Lab 1.
    - Police Outbound Dispatches includes this transfer.
    - Police Incoming Awaiting Receipt strictly excludes this transfer.
    - can_accept is False for Police, can_cancel is True.
    - Direct API calls by police1 to accept or acknowledge fail with HTTP 403 Forbidden.
    """
    data = federation_auth_fixture
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])

    # 1. Police initiates transfer
    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={
            'destination_station_type': 'lab',
            'destination_station_id': data['lab']['lab_id'],
            'destination_login_id': data['lab']['login_id'],
            'notes': 'Transfer blood-stained shirt to Lab 1 for forensic serology'
        },
        headers={'Authorization': f'Bearer {police_token}'}
    )
    assert init_res.status_code == 201
    transfer_data = init_res.get_json()['data']
    transfer_code = transfer_data['transfer_code']
    raw_token = transfer_data['raw_token']

    # 2. Check Police Outbound Dispatches
    outbound_res = client.get(
        "/api/evidence/custody/handshakes?direction=outbound",
        headers={'Authorization': f'Bearer {police_token}'}
    )
    assert outbound_res.status_code == 200
    outbound_transfers = outbound_res.get_json()['transfers']
    assert any(t['transfer_code'] == transfer_code for t in outbound_transfers)

    # Verify metadata on the transfer record for police
    police_transfer = next(t for t in outbound_transfers if t['transfer_code'] == transfer_code)
    assert police_transfer['is_sender'] is True
    assert police_transfer['is_recipient'] is False
    assert police_transfer['can_accept'] is False
    assert police_transfer['can_cancel'] is True
    assert police_transfer['direction'] == 'outbound'

    # 3. Check Police Incoming Awaiting Receipt (must be excluded!)
    incoming_res = client.get(
        "/api/evidence/custody/handshakes?direction=incoming",
        headers={'Authorization': f'Bearer {police_token}'}
    )
    assert incoming_res.status_code == 200
    incoming_transfers = incoming_res.get_json()['transfers']
    assert not any(t['transfer_code'] == transfer_code for t in incoming_transfers)

    # 4. Direct API Attack: police1 attempts 1-click acceptance -> HTTP 403
    police_accept_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/accept",
        json={'notes': 'Self acceptance attempt'},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    assert police_accept_res.status_code == 403
    assert 'cannot accept their own' in police_accept_res.get_json().get('error', '').lower()

    # 5. Direct API Attack: police1 attempts manual raw-token acknowledgement -> HTTP 403
    police_ack_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/acknowledge",
        json={'token': raw_token, 'notes': 'Self token acknowledge attempt'},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    assert police_ack_res.status_code == 403
    assert 'cannot accept their own' in police_ack_res.get_json().get('error', '').lower()


def test_lab_receives_and_accepts_custody_transfer(client, federation_auth_fixture):
    """
    Scenario steps 5-11:
    - lab1 sees incoming transfer under Incoming Awaiting Receipt.
    - lab1 can_accept is True, is_sender is False.
    - lab1 accepts the transfer via 1-click.
    - SHA-256 verification succeeds.
    - Report.current_custodian_id updates to lab1.
    - Transfer status transitions to ACCEPTED.
    - Police sees ACCEPTED in transfer history.
    """
    data = federation_auth_fixture
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    lab_token = make_jwt(data['lab']['login_id'], 'lab', data['lab']['username'])

    # 1. Police initiates transfer
    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={
            'destination_station_type': 'lab',
            'destination_station_id': data['lab']['lab_id'],
            'destination_login_id': data['lab']['login_id'],
            'notes': 'Transfer blood-stained shirt to Lab 1'
        },
        headers={'Authorization': f'Bearer {police_token}'}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    # 2. Lab checks Incoming Awaiting Receipt
    lab_incoming_res = client.get(
        "/api/evidence/custody/handshakes?direction=incoming",
        headers={'Authorization': f'Bearer {lab_token}'}
    )
    assert lab_incoming_res.status_code == 200
    lab_incoming = lab_incoming_res.get_json()['transfers']
    assert any(t['transfer_code'] == transfer_code for t in lab_incoming)

    lab_transfer = next(t for t in lab_incoming if t['transfer_code'] == transfer_code)
    assert lab_transfer['is_sender'] is False
    assert lab_transfer['is_recipient'] is True
    assert lab_transfer['can_accept'] is True
    assert lab_transfer['can_reject'] is True
    assert lab_transfer['can_cancel'] is False
    assert lab_transfer['direction'] == 'incoming'

    # 3. Lab accepts transfer via 1-click
    accept_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/accept",
        json={'notes': 'Exhibits package inspected, seal intact, intake accepted.'},
        headers={'Authorization': f'Bearer {lab_token}'}
    )
    assert accept_res.status_code == 200
    accepted_data = accept_res.get_json()['data']
    assert accepted_data['status'] == 'ACCEPTED'
    assert accepted_data['verified_sha256'] == data['baseline_sha256']

    # 4. Verify custody mutated in database
    with db_session() as session:
        rep = session.query(Report).filter_by(report_id=data['report_id']).first()
        assert rep.current_custodian_id == data['lab']['login_id']
        assert rep.lab_id == data['lab']['lab_id']

        trf = session.query(CustodyTransfer).filter_by(transfer_code=transfer_code).first()
        assert trf.status == 'ACCEPTED'
        assert trf.token_hash.startswith('REDEEMED_')

    # 5. Police views transfer history -> Status is ACCEPTED
    police_hist_res = client.get(
        "/api/evidence/custody/handshakes",
        headers={'Authorization': f'Bearer {police_token}'}
    )
    assert police_hist_res.status_code == 200
    hist = police_hist_res.get_json()['transfers']
    police_view = next(t for t in hist if t['transfer_code'] == transfer_code)
    assert police_view['status'] == 'ACCEPTED'
    assert police_view['can_accept'] is False
    assert police_view['can_cancel'] is False


def test_unrelated_agency_cannot_view_or_accept(client, federation_auth_fixture):
    """
    Scenario step 13:
    - Third-party agency (hospital1) cannot view or accept transfer addressed to lab1.
    """
    data = federation_auth_fixture
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    hosp_token = make_jwt(data['hospital']['login_id'], 'hospital', data['hospital']['username'])

    # 1. Police initiates transfer to Lab 1
    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={
            'destination_station_type': 'lab',
            'destination_station_id': data['lab']['lab_id'],
            'notes': 'Transfer to Lab 1 only'
        },
        headers={'Authorization': f'Bearer {police_token}'}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    # 2. Hospital checks incoming transfers -> Not present
    hosp_incoming_res = client.get(
        "/api/evidence/custody/handshakes?direction=incoming",
        headers={'Authorization': f'Bearer {hosp_token}'}
    )
    assert hosp_incoming_res.status_code == 200
    hosp_incoming = hosp_incoming_res.get_json()['transfers']
    assert not any(t['transfer_code'] == transfer_code for t in hosp_incoming)

    # 3. Direct API attack: Hospital tries to accept transfer addressed to Lab -> HTTP 403
    hosp_accept_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/accept",
        json={'notes': 'Hospital unauthorized acceptance attempt'},
        headers={'Authorization': f'Bearer {hosp_token}'}
    )
    assert hosp_accept_res.status_code == 403


def test_recipient_rejection_and_sender_cancellation_authorization(client, federation_auth_fixture):
    """
    Verify rejection and cancellation permissions:
    - Only recipient or admin can reject (sender cannot reject their own transfer).
    - Only sender or admin can cancel (recipient cannot cancel incoming transfer).
    """
    data = federation_auth_fixture
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    lab_token = make_jwt(data['lab']['login_id'], 'lab', data['lab']['username'])

    # 1. Initiate transfer
    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={
            'destination_station_type': 'lab',
            'destination_station_id': data['lab']['lab_id']
        },
        headers={'Authorization': f'Bearer {police_token}'}
    )
    transfer_code = init_res.get_json()['data']['transfer_code']

    # 2. Sender (Police) tries to REJECT own transfer -> HTTP 403
    sender_reject_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/reject",
        json={'reason': 'Sender trying to reject'},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    assert sender_reject_res.status_code == 403

    # 3. Recipient (Lab) tries to CANCEL incoming transfer -> HTTP 403
    recipient_cancel_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/cancel",
        json={'reason': 'Recipient trying to cancel'},
        headers={'Authorization': f'Bearer {lab_token}'}
    )
    assert recipient_cancel_res.status_code == 403

    # 4. Sender (Police) CANCELS own transfer -> HTTP 200
    sender_cancel_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/cancel",
        json={'reason': 'Transferred to wrong lab by mistake.'},
        headers={'Authorization': f'Bearer {police_token}'}
    )
    assert sender_cancel_res.status_code == 200
    assert sender_cancel_res.get_json()['data']['status'] == 'CANCELLED'

    # 5. After cancellation, Lab cannot accept -> HTTP 400
    lab_accept_cancelled = client.post(
        f"/api/evidence/custody/handshake/{transfer_code}/accept",
        json={},
        headers={'Authorization': f'Bearer {lab_token}'}
    )
    assert lab_accept_cancelled.status_code == 400
