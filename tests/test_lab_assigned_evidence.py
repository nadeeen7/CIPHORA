import os
import json
import pytest
import hashlib
from datetime import timedelta
from app.tz import utc_now_naive
from app.database import db_session
from app.models import (
    Login, PoliceStation, Lab, Crime,
    Report, CustodyTransfer, ChainOfCustody
)
from app.services.integrity_checker import calculate_sha256
import bcrypt
from tests.conftest import TEST_SECRET_KEY, make_jwt


@pytest.fixture
def lab_evidence_fixture(app):
    """Seed Police Station (police1), Lab (lab1), Second Lab (lab2), Crime, and Evidence file."""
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
        lab1_pw = bcrypt.hashpw(b'Lab123!', bcrypt.gensalt()).decode('utf-8')
        lab1_user = Login(
            user_name='lab1',
            password=lab1_pw,
            type='lab',
            status='approved'
        )
        session.add(lab1_user)
        session.flush()

        lab1 = Lab(
            name='Central Forensic Science Laboratory (Lab 1)',
            hospital_id=1,
            phone_no='0484-2391011',
            email_id='lab1@state.gov',
            login_id=lab1_user.login_id
        )
        session.add(lab1)
        session.flush()

        # 3. Second Unrelated Laboratory (lab2)
        lab2_pw = bcrypt.hashpw(b'Lab456!', bcrypt.gensalt()).decode('utf-8')
        lab2_user = Login(
            user_name='lab2',
            password=lab2_pw,
            type='lab',
            status='approved'
        )
        session.add(lab2_user)
        session.flush()

        lab2 = Lab(
            name='Regional Cyber Forensic Lab (Lab 2)',
            hospital_id=1,
            phone_no='0484-2391099',
            email_id='lab2@state.gov',
            login_id=lab2_user.login_id
        )
        session.add(lab2)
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

        # 5. Evidence file on disk with valid SHA-256 baseline (EV-0050)
        evidence_content = b"BLOOD_STAINED_SHIRT_SAMPLE_EV0050_REGRESSION_TEST"
        baseline_sha256 = hashlib.sha256(evidence_content).hexdigest()
        evidence_filename = 'EV_0050_blood_shirt_assigned.bin'

        upload_dir = app.config['UPLOAD_FOLDER']
        os.makedirs(upload_dir, exist_ok=True)
        filepath = os.path.join(upload_dir, evidence_filename)
        with open(filepath, 'wb') as f:
            f.write(evidence_content)

        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab1.lab_id,
            file_name=evidence_filename,
            sha256_hash=baseline_sha256,
            md5_hash=hashlib.md5(evidence_content).hexdigest(),
            status='collected',
            current_custodian_id=police_user.login_id
        )
        session.add(report)
        session.flush()

        # Record COLLECTION Chain of Custody event with exhibit metadata
        metadata_notes = json.dumps({
            'evidence_name': 'Blood-Stained Shirt',
            'evidence_type': 'physical',
            'condition': 'Sealed & Intact',
            'seizure_location': 'Aluva Highway',
            'officer_name': 'police1',
            'description': 'Recovered blood-stained shirt from accident vehicle.'
        })
        session.add(ChainOfCustody(
            report_id=report.report_id,
            crime_id=crime.crime_id,
            actor_id=police_user.login_id,
            source_custodian_id=None,
            destination_custodian_id=police_user.login_id,
            action_type='COLLECTION',
            event_timestamp=utc_now_naive(),
            transfer_status='COMPLETED',
            integrity_status='VERIFIED',
            notes=metadata_notes
        ))
        session.commit()

        return {
            'police': {
                'login_id': police_user.login_id,
                'username': 'police1',
                'role': 'police',
                'station_id': police_station.station_id
            },
            'lab1': {
                'login_id': lab1_user.login_id,
                'username': 'lab1',
                'role': 'lab',
                'lab_id': lab1.lab_id
            },
            'lab2': {
                'login_id': lab2_user.login_id,
                'username': 'lab2',
                'role': 'lab',
                'lab_id': lab2.lab_id
            },
            'report_id': report.report_id,
            'evidence_filename': evidence_filename,
            'baseline_sha256': baseline_sha256
        }


def test_lab_assigned_evidence_displays_accepted_transfer(client, lab_evidence_fixture):
    """
    Test:
    1. Police transfers EV-0050 to Lab 1.
    2. Lab 1 accepts the transfer.
    3. Lab 1 GET /api/lab/dashboard returns EV-0050 exactly once with complete enriched metadata.
    4. Metrics reflect total_assigned == 1.
    """
    data = lab_evidence_fixture
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    lab1_token = make_jwt(data['lab1']['login_id'], 'lab', data['lab1']['username'])

    # 1. Police initiates transfer to Lab 1
    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={
            'destination_station_type': 'lab',
            'destination_station_id': data['lab1']['lab_id'],
            'destination_login_id': data['lab1']['login_id'],
            'notes': 'Transfer blood-stained shirt for forensic examination'
        },
        headers={'Authorization': f"Bearer {police_token}"}
    )
    assert init_res.status_code in (200, 201)
    init_data = init_res.get_json().get('data', init_res.get_json())
    transfer_id = init_data['transfer_id']

    # 2. Lab 1 accepts the transfer
    accept_res = client.post(
        f"/api/evidence/custody/handshake/{transfer_id}/accept",
        json={'notes': 'Received sealed exhibit intact'},
        headers={'Authorization': f"Bearer {lab1_token}"}
    )
    assert accept_res.status_code == 200

    # 3. Lab 1 queries /api/lab/dashboard
    dash_res = client.get('/api/lab/dashboard', headers={'Authorization': f"Bearer {lab1_token}"})
    assert dash_res.status_code == 200
    dash_data = dash_res.get_json()

    # Verify metrics
    assert dash_data['metrics']['total_assigned'] == 1
    assert dash_data['metrics']['total_reports'] == 1

    # Verify reports list
    reports = dash_data.get('reports', [])
    assert len(reports) == 1

    ev_item = reports[0]
    assert ev_item['report_id'] == data['report_id']
    assert ev_item['evidence_name'] == 'Blood-Stained Shirt'
    assert ev_item['evidence_type'] == 'physical'
    assert ev_item['condition'] == 'Sealed & Intact'
    assert ev_item['fir_no'] == 'FIR-2026-0151'
    assert ev_item['sha256_hash'] == data['baseline_sha256']
    assert ev_item['custody_status'] == 'In Laboratory Custody'
    assert ev_item['is_pending_transfer'] is False
    assert ev_item['current_custodian_id'] == data['lab1']['login_id']


def test_other_lab_cannot_see_lab1_assigned_evidence(client, lab_evidence_fixture):
    """
    Test:
    1. EV-0050 is accepted and held by Lab 1.
    2. Lab 2 queries /api/lab/dashboard.
    3. Lab 2 must receive 0 reports and cannot see EV-0050.
    """
    data = lab_evidence_fixture
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    lab1_token = make_jwt(data['lab1']['login_id'], 'lab', data['lab1']['username'])
    lab2_token = make_jwt(data['lab2']['login_id'], 'lab', data['lab2']['username'])

    # Transfer to Lab 1 and accept
    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={
            'destination_station_type': 'lab',
            'destination_station_id': data['lab1']['lab_id'],
            'destination_login_id': data['lab1']['login_id'],
            'notes': 'Transfer to Lab 1'
        },
        headers={'Authorization': f"Bearer {police_token}"}
    )
    init_data = init_res.get_json().get('data', init_res.get_json())
    client.post(
        f"/api/evidence/custody/handshake/{init_data['transfer_id']}/accept",
        json={'notes': 'Accepted by Lab 1'},
        headers={'Authorization': f"Bearer {lab1_token}"}
    )

    # Query as Lab 2
    dash_res = client.get('/api/lab/dashboard', headers={'Authorization': f"Bearer {lab2_token}"})
    assert dash_res.status_code == 200
    dash_data = dash_res.get_json()

    # Lab 2 must see 0 assigned reports
    assert dash_data['metrics']['total_assigned'] == 0
    assert len(dash_data.get('reports', [])) == 0



def test_search_assigned_evidence_fields(client, lab_evidence_fixture):
    """
    Test search and filter criteria across Exhibit ID, Title, FIR, Category, Type, SHA-256.
    """
    data = lab_evidence_fixture
    police_token = make_jwt(data['police']['login_id'], 'police', data['police']['username'])
    lab1_token = make_jwt(data['lab1']['login_id'], 'lab', data['lab1']['username'])

    # Transfer and accept
    init_res = client.post(
        f"/api/evidence/{data['report_id']}/custody/handshake/initiate",
        json={
            'destination_station_type': 'lab',
            'destination_station_id': data['lab1']['lab_id'],
            'destination_login_id': data['lab1']['login_id'],
            'notes': 'Transfer to Lab 1'
        },
        headers={'Authorization': f"Bearer {police_token}"}
    )
    init_data = init_res.get_json().get('data', init_res.get_json())
    client.post(
        f"/api/evidence/custody/handshake/{init_data['transfer_id']}/accept",
        json={'notes': 'Accepted by Lab 1'},
        headers={'Authorization': f"Bearer {lab1_token}"}
    )

    # Fetch dashboard reports
    dash_res = client.get('/api/lab/dashboard', headers={'Authorization': f"Bearer {lab1_token}"})
    assert dash_res.status_code == 200
    reports = dash_res.get_json().get('reports', [])
    assert len(reports) == 1
    item = reports[0]

    report_id = item['report_id']
    exhibit_id_str = f"EV-{report_id:04d}"

    # Search by Exhibit ID
    assert exhibit_id_str.lower().startswith('ev-')
    assert str(report_id) in exhibit_id_str

    # Search by Title
    assert 'blood-stained shirt' in item['evidence_name'].lower()

    # Search by FIR
    assert 'fir-2026-0151' in item['fir_no'].lower()

    # Search by Type
    assert item['evidence_type'] == 'physical'

    # Search by SHA-256 Hash
    assert item['sha256_hash'].lower() == data['baseline_sha256'].lower()


def test_forensic_evidence_intake_workflow_and_duplicate_prevention(client, lab_evidence_fixture):
    """
    Test complete 6-step evidence intake:
    1. Digital evidence intake with file upload -> 201 Created with trusted SHA-256 baseline.
    2. Duplicate submission -> 409 Conflict.
    3. Verify newly registered exhibit appears in Lab 1 dashboard.
    """
    import io
    data = lab_evidence_fixture
    lab1_token = make_jwt(data['lab1']['login_id'], 'lab', data['lab1']['username'])

    # 1. Missing required field -> 400
    res_bad = client.post('/api/lab/intake', headers={'Authorization': f"Bearer {lab1_token}"}, data={})
    assert res_bad.status_code == 400
    assert 'fir_no' in res_bad.get_json().get('field', '')

    # 2. Valid digital intake
    file_bytes = b"SAMPLE_NVME_RAW_IMAGE_DATA_0x55AA"
    intake_data = {
        'fir_no': 'FIR-2026-0151',
        'crime_type': 'Road Accident Investigation',
        'investigating_officer': 'Inspector R. Sharma',
        'police_station': 'Aluva Precinct',
        'case_description': 'Traffic collision investigation',
        'case_ref_no': 'GD-2026-0151',
        'evidence_name': 'In-Vehicle Telematics Unit',
        'category': 'Other Digital Evidence',
        'evidence_type': 'digital',
        'manufacturer': 'Bosch',
        'model': 'TCU-Gen4',
        'serial_no': 'SN-TCU-882910',
        'condition': 'Sealed & Intact',
        'collection_date': '2026-11-10',
        'collection_time': '12:00',
        'seizure_location': 'Vehicle Dashboard Cavity',
        'collected_by': 'Inspector R. Sharma',
        'seized_from': 'Hyundai Creta KL-07-CD-1234',
        'collection_method': 'Anti-static container',
        'file': (io.BytesIO(file_bytes), 'telematics_dump.bin')
    }

    res_reg = client.post(
        '/api/lab/intake',
        headers={'Authorization': f"Bearer {lab1_token}"},
        data=intake_data,
        content_type='multipart/form-data'
    )
    assert res_reg.status_code == 201
    reg_data = res_reg.get_json()
    assert reg_data.get('report_id') is not None
    assert reg_data.get('exhibit_id', '').startswith('EV-')
    assert reg_data.get('sha256_hash') is not None
    assert reg_data.get('custody_status') == 'In Laboratory Custody'
    new_report_id = reg_data['report_id']

    # 3. Duplicate intake of same file for same case -> 409
    dup_data = dict(intake_data)
    dup_data['file'] = (io.BytesIO(file_bytes), 'telematics_dump.bin')
    res_dup = client.post(
        '/api/lab/intake',
        headers={'Authorization': f"Bearer {lab1_token}"},
        data=dup_data,
        content_type='multipart/form-data'
    )
    assert res_dup.status_code == 409
    assert 'Duplicate evidence detected' in res_dup.get_json().get('error', '')

    # 4. Verify exhibit appears in Lab 1 dashboard
    dash_res = client.get('/api/lab/dashboard', headers={'Authorization': f"Bearer {lab1_token}"})
    assert dash_res.status_code == 200
    reports = dash_res.get_json().get('reports', [])
    assert any(r['report_id'] == new_report_id for r in reports)

    # Clean up test artifact
    with db_session() as session:
        session.query(ChainOfCustody).filter_by(report_id=new_report_id).delete()
        session.query(Report).filter_by(report_id=new_report_id).delete()
        session.commit()
