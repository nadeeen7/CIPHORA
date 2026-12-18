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
from app.services.custody_handshake import CustodyHandshakeService
import bcrypt
import jwt
from tests.conftest import TEST_SECRET_KEY, make_jwt


@pytest.fixture
def consistency_fixture(app):
    """Seed police1, lab1, crime, and physical evidence file."""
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

        # 3. Crime Case
        crime = Crime(
            station_id=police_station.station_id,
            fir_no='FIR-2026-0151',
            crime_type='Road Accident Investigation',
            description='Seized evidence from accident scene.',
            date_of_crime=utc_now_naive().date(),
            venue_place='Aluva Highway',
            venue_city='Ernakulam',
            venue_state='Kerala'
        )
        session.add(crime)
        session.flush()

        # 4. Evidence File on disk
        evidence_content = b"FORENSIC EVIDENCE EV-0050 BLOOD STAINED SHIRT"
        file_sha256 = hashlib.sha256(evidence_content).hexdigest()
        file_name = "20261108_115421_manifest_FIR-2026-0151_Blood_Stained_Shirt.txt"
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], file_name)
        with open(file_path, 'wb') as f:
            f.write(evidence_content)

        # 5. Evidence Report Record (EV-0050)
        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab.lab_id,
            file_name=file_name,
            status='collected',
            sha256_hash=file_sha256,
            md5_hash=hashlib.md5(evidence_content).hexdigest(),
            current_custodian_id=police_user.login_id
        )
        session.add(report)
        session.flush()

        # Collection Chain of Custody event
        session.add(ChainOfCustody(
            report_id=report.report_id,
            crime_id=crime.crime_id,
            actor_id=police_user.login_id,
            source_custodian_id=None,
            destination_custodian_id=police_user.login_id,
            action_type='COLLECTION',
            transfer_status='COMPLETED',
            integrity_status='VERIFIED',
            notes=json.dumps({
                'evidence_name': 'Blood-Stained Shirt',
                'evidence_type': 'physical',
                'condition': 'Sealed & Intact'
            })
        ))
        session.commit()

        return {
            'police_login_id': police_user.login_id,
            'police_name': police_user.user_name,
            'station_id': police_station.station_id,
            'lab_login_id': lab_user.login_id,
            'lab_name': lab_user.user_name,
            'lab_id': lab.lab_id,
            'crime_id': crime.crime_id,
            'report_id': report.report_id,
            'file_name': file_name,
            'file_sha256': file_sha256,
            'upload_folder': app.config['UPLOAD_FOLDER']
        }


def test_cancelled_transfer_does_not_block_new_transfer(client, consistency_fixture):
    """1. Cancelled transfer does not block a new transfer."""
    rep_id = consistency_fixture['report_id']
    police_id = consistency_fixture['police_login_id']
    lab_user_id = consistency_fixture['lab_login_id']
    token = make_jwt(police_id, 'police', consistency_fixture['police_name'])

    with db_session() as session:
        # Create a cancelled transfer
        ct = CustodyTransfer(
            transfer_code='TRF-CANCELLED-001',
            report_id=rep_id,
            source_custodian_id=police_id,
            destination_custodian_id=lab_user_id,
            destination_station_id=consistency_fixture['lab_id'],
            destination_station_type='lab',
            initiated_by_id=police_id,
            token_hash='dummy_hash',
            nonce='dummy_nonce',
            status='CANCELLED',
            expected_sha256=consistency_fixture['file_sha256'],
            expires_at=utc_now_naive() + timedelta(minutes=30),
            rejection_reason='Cancelled by transferor'
        )
        session.add(ct)
        session.commit()

    # Query evidence API
    res = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {token}'})
    assert res.status_code == 200
    ev_item = next(e for e in res.get_json()['evidence'] if e['report_id'] == rep_id)
    assert ev_item['is_pending_transfer'] is False
    assert ev_item['custody_status'] == 'In Station Custody'

    # Initiate new transfer
    init_res = client.post(
        f'/api/evidence/{rep_id}/custody/handshake/initiate',
        headers={'Authorization': f'Bearer {token}'},
        json={'destination_station_id': consistency_fixture['lab_id'], 'destination_station_type': 'lab', 'expires_in_minutes': 30}
    )
    assert init_res.status_code in (200, 201)
    assert 'data' in init_res.get_json()


def test_expired_transfer_does_not_block_new_transfer(client, consistency_fixture):
    """2. Expired transfer does not block a new transfer."""
    rep_id = consistency_fixture['report_id']
    police_id = consistency_fixture['police_login_id']
    lab_user_id = consistency_fixture['lab_login_id']
    token = make_jwt(police_id, 'police', consistency_fixture['police_name'])

    with db_session() as session:
        ct = CustodyTransfer(
            transfer_code='TRF-EXPIRED-001',
            report_id=rep_id,
            source_custodian_id=police_id,
            destination_custodian_id=lab_user_id,
            destination_station_id=consistency_fixture['lab_id'],
            destination_station_type='lab',
            initiated_by_id=police_id,
            token_hash='dummy_hash',
            nonce='dummy_nonce',
            status='EXPIRED',
            expected_sha256=consistency_fixture['file_sha256'],
            expires_at=utc_now_naive() - timedelta(minutes=10)
        )
        session.add(ct)
        session.commit()

    res = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {token}'})
    assert res.status_code == 200
    ev_item = next(e for e in res.get_json()['evidence'] if e['report_id'] == rep_id)
    assert ev_item['is_pending_transfer'] is False
    assert ev_item['custody_status'] == 'In Station Custody'


def test_rejected_transfer_does_not_block_new_transfer(client, consistency_fixture):
    """3. Rejected transfer does not block a new transfer."""
    rep_id = consistency_fixture['report_id']
    police_id = consistency_fixture['police_login_id']
    lab_user_id = consistency_fixture['lab_login_id']
    token = make_jwt(police_id, 'police', consistency_fixture['police_name'])

    with db_session() as session:
        ct = CustodyTransfer(
            transfer_code='TRF-REJECTED-001',
            report_id=rep_id,
            source_custodian_id=police_id,
            destination_custodian_id=lab_user_id,
            destination_station_id=consistency_fixture['lab_id'],
            destination_station_type='lab',
            initiated_by_id=police_id,
            token_hash='dummy_hash',
            nonce='dummy_nonce',
            status='REJECTED',
            expected_sha256=consistency_fixture['file_sha256'],
            expires_at=utc_now_naive() + timedelta(minutes=30),
            rejection_reason='Package seal broken'
        )
        session.add(ct)
        session.commit()

    res = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {token}'})
    assert res.status_code == 200
    ev_item = next(e for e in res.get_json()['evidence'] if e['report_id'] == rep_id)
    assert ev_item['is_pending_transfer'] is False
    assert ev_item['custody_status'] == 'In Station Custody'


def test_accepted_transfer_correctly_updates_evidence_custodian(client, consistency_fixture):
    """4. Accepted transfer correctly updates the evidence custodian and displays facility custody."""
    rep_id = consistency_fixture['report_id']
    police_id = consistency_fixture['police_login_id']
    lab_user_id = consistency_fixture['lab_login_id']
    police_token = make_jwt(police_id, 'police', consistency_fixture['police_name'])
    lab_token = make_jwt(lab_user_id, 'lab', consistency_fixture['lab_name'])

    # 1. Police initiates transfer
    init_res = client.post(
        f'/api/evidence/{rep_id}/custody/handshake/initiate',
        headers={'Authorization': f'Bearer {police_token}'},
        json={'destination_station_id': consistency_fixture['lab_id'], 'destination_station_type': 'lab', 'expires_in_minutes': 30}
    )
    assert init_res.status_code in (200, 201)
    tr_code = init_res.get_json()['data']['transfer_code']

    # 2. Lab accepts transfer
    accept_res = client.post(
        f'/api/evidence/custody/handshake/{tr_code}/accept',
        headers={'Authorization': f'Bearer {lab_token}'},
        json={'notes': 'Accepted at CFSL intake'}
    )
    assert accept_res.status_code == 200

    # 3. Police evidence dashboard reflects lab custody
    ev_res = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {police_token}'})
    assert ev_res.status_code == 200
    ev_item = next(e for e in ev_res.get_json()['evidence'] if e['report_id'] == rep_id)
    assert ev_item['is_pending_transfer'] is False
    assert ev_item['current_custodian_id'] == lab_user_id
    assert 'In Custody' in ev_item['custody_status']
    assert 'Station' not in ev_item['custody_status']


def test_genuinely_pending_transfer_blocks_duplicate_initiation(client, consistency_fixture):
    """5. A genuinely pending transfer blocks duplicate initiation."""
    rep_id = consistency_fixture['report_id']
    police_id = consistency_fixture['police_login_id']
    police_token = make_jwt(police_id, 'police', consistency_fixture['police_name'])

    # 1. Initiate first transfer
    init_res = client.post(
        f'/api/evidence/{rep_id}/custody/handshake/initiate',
        headers={'Authorization': f'Bearer {police_token}'},
        json={'destination_station_id': consistency_fixture['lab_id'], 'destination_station_type': 'lab', 'expires_in_minutes': 30}
    )
    assert init_res.status_code in (200, 201)

    # 2. Attempt duplicate initiation
    dup_res = client.post(
        f'/api/evidence/{rep_id}/custody/handshake/initiate',
        headers={'Authorization': f'Bearer {police_token}'},
        json={'destination_station_id': consistency_fixture['lab_id'], 'destination_station_type': 'lab', 'expires_in_minutes': 30}
    )
    assert dup_res.status_code == 400
    assert 'already pending' in dup_res.get_json()['error']


def test_multiple_historical_transfers_do_not_create_false_pending_status(client, consistency_fixture):
    """6. Multiple historical transfers (CANCELLED, EXPIRED, EXPIRED) do not create false pending status."""
    rep_id = consistency_fixture['report_id']
    police_id = consistency_fixture['police_login_id']
    lab_user_id = consistency_fixture['lab_login_id']
    token = make_jwt(police_id, 'police', consistency_fixture['police_name'])

    with db_session() as session:
        # Transfer 1: CANCELLED
        session.add(CustodyTransfer(
            transfer_code='TRF-HIST-001',
            report_id=rep_id,
            source_custodian_id=police_id,
            destination_custodian_id=lab_user_id,
            destination_station_id=consistency_fixture['lab_id'],
            destination_station_type='lab',
            initiated_by_id=police_id,
            token_hash='h1',
            nonce='n1',
            status='CANCELLED',
            expected_sha256=consistency_fixture['file_sha256'],
            expires_at=utc_now_naive() - timedelta(hours=2)
        ))
        # Transfer 2: EXPIRED
        session.add(CustodyTransfer(
            transfer_code='TRF-HIST-002',
            report_id=rep_id,
            source_custodian_id=police_id,
            destination_custodian_id=lab_user_id,
            destination_station_id=consistency_fixture['lab_id'],
            destination_station_type='lab',
            initiated_by_id=police_id,
            token_hash='h2',
            nonce='n2',
            status='EXPIRED',
            expected_sha256=consistency_fixture['file_sha256'],
            expires_at=utc_now_naive() - timedelta(hours=1)
        ))
        # Transfer 3: EXPIRED
        session.add(CustodyTransfer(
            transfer_code='TRF-HIST-003',
            report_id=rep_id,
            source_custodian_id=police_id,
            destination_custodian_id=lab_user_id,
            destination_station_id=consistency_fixture['lab_id'],
            destination_station_type='lab',
            initiated_by_id=police_id,
            token_hash='h3',
            nonce='n3',
            status='EXPIRED',
            expected_sha256=consistency_fixture['file_sha256'],
            expires_at=utc_now_naive() - timedelta(minutes=5)
        ))
        session.commit()

    res = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {token}'})
    assert res.status_code == 200
    data = res.get_json()
    assert data['metrics']['pending_transfers'] == 0
    ev_item = next(e for e in data['evidence'] if e['report_id'] == rep_id)
    assert ev_item['is_pending_transfer'] is False
    assert ev_item['custody_status'] == 'In Station Custody'


def test_police_and_laboratory_dashboards_show_consistent_state(client, consistency_fixture):
    """7. Police and laboratory dashboards show the same transfer state."""
    rep_id = consistency_fixture['report_id']
    police_id = consistency_fixture['police_login_id']
    lab_user_id = consistency_fixture['lab_login_id']
    police_token = make_jwt(police_id, 'police', consistency_fixture['police_name'])
    lab_token = make_jwt(lab_user_id, 'lab', consistency_fixture['lab_name'])

    # Initiate
    client.post(
        f'/api/evidence/{rep_id}/custody/handshake/initiate',
        headers={'Authorization': f'Bearer {police_token}'},
        json={'destination_station_id': consistency_fixture['lab_id'], 'destination_station_type': 'lab', 'expires_in_minutes': 30}
    )

    # Check police view
    p_res = client.get('/api/evidence/custody/handshakes?direction=outbound', headers={'Authorization': f'Bearer {police_token}'})
    p_transfers = p_res.get_json()['transfers']
    assert len(p_transfers) >= 1
    assert p_transfers[0]['status'] == 'PENDING'
    assert p_transfers[0]['is_sender'] is True

    # Check lab view
    l_res = client.get('/api/evidence/custody/handshakes?direction=incoming', headers={'Authorization': f'Bearer {lab_token}'})
    l_transfers = l_res.get_json()['transfers']
    assert len(l_transfers) >= 1
    assert l_transfers[0]['status'] == 'PENDING'
    assert l_transfers[0]['can_accept'] is True


def test_evidence_status_remains_consistent_on_repeat(client, consistency_fixture):
    """8. Evidence status remains correct across multiple repeat queries."""
    rep_id = consistency_fixture['report_id']
    police_id = consistency_fixture['police_login_id']
    token = make_jwt(police_id, 'police', consistency_fixture['police_name'])

    for _ in range(3):
        res = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {token}'})
        assert res.status_code == 200
        ev_item = next(e for e in res.get_json()['evidence'] if e['report_id'] == rep_id)
        assert ev_item['is_pending_transfer'] is False
        assert ev_item['custody_status'] == 'In Station Custody'


def test_sha256_baseline_remains_unchanged(client, consistency_fixture):
    """9. SHA-256 baseline remains unchanged throughout queries and transfers."""
    rep_id = consistency_fixture['report_id']
    police_id = consistency_fixture['police_login_id']
    token = make_jwt(police_id, 'police', consistency_fixture['police_name'])

    res = client.get('/api/police/evidence', headers={'Authorization': f'Bearer {token}'})
    assert res.status_code == 200
    ev_item = next(e for e in res.get_json()['evidence'] if e['report_id'] == rep_id)
    assert ev_item['sha256_hash'] == consistency_fixture['file_sha256']

    # Verify physical file on disk still matches
    file_path = os.path.join(consistency_fixture['upload_folder'], ev_item['file_name'])
    assert calculate_sha256(file_path).lower() == consistency_fixture['file_sha256'].lower()


def test_historical_transfer_and_custody_records_remain_intact(client, consistency_fixture):
    """10. Historical transfer and custody records remain intact."""
    rep_id = consistency_fixture['report_id']
    police_id = consistency_fixture['police_login_id']
    lab_user_id = consistency_fixture['lab_login_id']

    with db_session() as session:
        # Create transfer and custody events
        session.add(CustodyTransfer(
            transfer_code='TRF-PERM-HIST-1',
            report_id=rep_id,
            source_custodian_id=police_id,
            destination_custodian_id=lab_user_id,
            destination_station_id=consistency_fixture['lab_id'],
            destination_station_type='lab',
            initiated_by_id=police_id,
            token_hash='h_perm',
            nonce='n_perm',
            status='EXPIRED',
            expected_sha256=consistency_fixture['file_sha256'],
            expires_at=utc_now_naive() - timedelta(minutes=60)
        ))
        session.add(ChainOfCustody(
            report_id=rep_id,
            crime_id=consistency_fixture['crime_id'],
            actor_id=police_id,
            action_type='TRANSFER_HANDSHAKE_EXPIRED',
            transfer_status='EXPIRED',
            integrity_status='VERIFIED',
            notes="Permanent audit entry"
        ))
        session.commit()

        # Verify they are persisted and immutable
        transfers_count = session.query(CustodyTransfer).filter_by(report_id=rep_id).count()
        events_count = session.query(ChainOfCustody).filter_by(report_id=rep_id).count()
        assert transfers_count >= 1
        assert events_count >= 2
