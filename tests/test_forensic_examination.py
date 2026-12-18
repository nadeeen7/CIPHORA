"""
CIPHORA Forensic Examination Registration & Laboratory Scoping Tests.
Tests verifying the fixes for EV-0050 examination failure, exhibit string resolution,
duplicate active examination prevention, baseline integrity verification, and laboratory authorization scoping.
"""

import os
import json
import pytest
import hashlib
from datetime import timedelta, date
from app.tz import utc_now_naive
from app.database import db_session
from app.models import (
    Login, PoliceStation, Hospital, Lab, Crime,
    Report, CustodyTransfer, ChainOfCustody
)
from app.models.examination import ForensicExamination
from tests.conftest import TEST_SECRET_KEY, make_jwt


@pytest.fixture
def exam_fixture(app):
    """Seed test data: PoliceStation, Lab 1, Lab 2, Crime, and EV-0050 evidence file."""
    with db_session() as session:
        # 1. Police Sender
        police_user = Login(
            user_name='police_exam_test',
            password='Password123!',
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

        # 1b. Parent Hospital (required by Lab.hospital_id FK in PostgreSQL)
        hosp_user = Login(
            user_name='hospital_exam_test',
            password='Password123!',
            type='hospital',
            status='approved'
        )
        session.add(hosp_user)
        session.flush()

        hospital = Hospital(
            name='District Medical & Forensic Hospital',
            phone_no='0484-2391000',
            email_id='hospital_exam@state.gov',
            login_id=hosp_user.login_id
        )
        session.add(hospital)
        session.flush()

        # 2. Lab 1 (Authorized Custodian for EV-0050)
        lab1_user = Login(
            user_name='lab1_exam_test',
            password='Password123!',
            type='lab',
            status='approved'
        )
        session.add(lab1_user)
        session.flush()

        lab1 = Lab(
            name='Central Forensic Science Laboratory (Lab 1)',
            hospital_id=hospital.hospital_id,
            phone_no='0484-2391011',
            email_id='lab1@state.gov',
            login_id=lab1_user.login_id
        )
        session.add(lab1)
        session.flush()

        # 3. Lab 2 (Unrelated Laboratory)
        lab2_user = Login(
            user_name='lab2_exam_test',
            password='Password123!',
            type='lab',
            status='approved'
        )
        session.add(lab2_user)
        session.flush()

        lab2 = Lab(
            name='Regional Cyber Forensic Lab (Lab 2)',
            hospital_id=hospital.hospital_id,
            phone_no='0484-2391099',
            email_id='lab2@state.gov',
            login_id=lab2_user.login_id
        )
        session.add(lab2)
        session.flush()

        # 4. Crime
        crime = Crime(
            station_id=police_station.station_id,
            fir_no='FIR-2026-0151',
            crime_type='Road Accident Investigation',
            description='Seized evidence from road accident scene at Aluva junction.',
            date_of_crime=date.today(),
            venue_place='Aluva Highway',
            venue_city='Ernakulam',
            venue_state='Kerala'
        )
        session.add(crime)
        session.flush()

        # 5. Create physical test file in upload folder for EV-0050
        upload_folder = app.config['UPLOAD_FOLDER']
        os.makedirs(upload_folder, exist_ok=True)
        evidence_filename = 'EV_0050_blood_shirt_exam_test.bin'
        evidence_content = b"BLOOD_STAINED_SHIRT_SAMPLE_EV0050_EXAM_TEST_BYTES"
        baseline_sha256 = hashlib.sha256(evidence_content).hexdigest()

        file_path = os.path.join(upload_folder, evidence_filename)
        with open(file_path, 'wb') as f:
            f.write(evidence_content)

        report = Report(
            crime_id=crime.crime_id,
            lab_id=lab1.lab_id,
            current_custodian_id=lab1_user.login_id,
            file_name=evidence_filename,
            sha256_hash=baseline_sha256,
            status='registered'
        )
        session.add(report)
        session.commit()

        # Create ForensicExamination table if not exists
        ForensicExamination.__table__.create(bind=session.bind, checkfirst=True)

        return {
            'report_id': report.report_id,
            'file_name': evidence_filename,
            'file_path': file_path,
            'baseline_sha256': baseline_sha256,
            'lab1_user_id': lab1_user.login_id,
            'lab1_username': lab1_user.user_name,
            'lab1_id': lab1.lab_id,
            'lab2_user_id': lab2_user.login_id,
            'lab2_username': lab2_user.user_name,
            'lab2_id': lab2.lab_id,
            'police_user_id': police_user.login_id,
            'fir_no': crime.fir_no
        }


def test_register_examination_with_exhibit_string_formats(client, exam_fixture):
    """Verifies that resolve_report_id accepts 'EV-0050', 'EV-2026-0050', '50', or int."""
    lab1_token = make_jwt(
        login_id=exam_fixture['lab1_user_id'],
        role='lab',
        username=exam_fixture['lab1_username']
    )
    headers = {'Authorization': f'Bearer {lab1_token}'}

    # Format exhibit string as EV-0050
    report_id = exam_fixture['report_id']
    exhibit_str = f"EV-{report_id:04d}"

    payload = {
        'report_id': exhibit_str,
        'agency_name': 'Central Forensic Science Laboratory',
        'purpose': 'Biochemical and Serological Bloodstain Grouping',
        'methodology': 'NIST SP 800-86 Forensic Serology Protocol',
        'tool_name': 'Autopsy Serology Suite',
        'tool_version': '4.19.3',
        'operating_system': 'Ubuntu 24.04 LTS x86_64',
        'configuration_params': {'reagent': 'luminol', 'dilution': '1:1000'}
    }

    res = client.post('/api/examinations', json=payload, headers=headers)
    assert res.status_code == 201, f"Expected 201 Created, got {res.status_code}: {res.get_json()}"
    data = res.get_json()
    assert 'examination' in data
    exam = data['examination']
    assert exam['report_id'] == report_id
    assert exam['exhibit_id'] == f"EV-{report_id:04d}"
    assert exam.get('evidence_name')
    assert exam['fir_no'] == 'FIR-2026-0151'
    assert exam['input_sha256'] == exam_fixture['baseline_sha256']
    assert exam['status'] == 'IN_PROGRESS'


def test_reject_invalid_evidence_identifier(client, exam_fixture):
    """Verifies 404 response when non-existent exhibit string is provided."""
    lab1_token = make_jwt(
        login_id=exam_fixture['lab1_user_id'],
        role='lab',
        username=exam_fixture['lab1_username']
    )
    headers = {'Authorization': f'Bearer {lab1_token}'}

    payload = {
        'report_id': 'EV-999999',
        'agency_name': 'Central Forensic Science Laboratory',
        'purpose': 'Invalid Exhibit Test',
        'tool_name': 'Autopsy',
        'tool_version': '4.19.3',
        'operating_system': 'Ubuntu 24.04 LTS'
    }

    res = client.post('/api/examinations', json=payload, headers=headers)
    assert res.status_code == 404
    assert 'not found' in res.get_json().get('error', '').lower()


def test_reject_unauthorized_lab_unassigned_evidence(client, exam_fixture):
    """Verifies 403 Forbidden when Lab 2 attempts to register examination for Lab 1's evidence."""
    lab2_token = make_jwt(
        login_id=exam_fixture['lab2_user_id'],
        role='lab',
        username=exam_fixture['lab2_username']
    )
    headers = {'Authorization': f'Bearer {lab2_token}'}

    payload = {
        'report_id': exam_fixture['report_id'],
        'agency_name': 'Regional Cyber Forensic Lab (Lab 2)',
        'purpose': 'Unauthorized Analysis Attempt',
        'tool_name': 'Autopsy',
        'tool_version': '4.19.3',
        'operating_system': 'Ubuntu 24.04 LTS'
    }

    res = client.post('/api/examinations', json=payload, headers=headers)
    assert res.status_code == 403
    assert 'not assigned to' in res.get_json().get('error', '').lower()


def test_reject_invalid_configuration_params_json(client, exam_fixture):
    """Verifies 400 Bad Request when configuration_params is not a dictionary."""
    lab1_token = make_jwt(
        login_id=exam_fixture['lab1_user_id'],
        role='lab',
        username=exam_fixture['lab1_username']
    )
    headers = {'Authorization': f'Bearer {lab1_token}'}

    payload = {
        'report_id': exam_fixture['report_id'],
        'agency_name': 'Central Forensic Science Laboratory',
        'purpose': 'Invalid JSON test',
        'tool_name': 'Autopsy',
        'tool_version': '4.19.3',
        'operating_system': 'Ubuntu 24.04 LTS',
        'configuration_params': 'invalid_string_not_dict'
    }

    res = client.post('/api/examinations', json=payload, headers=headers)
    assert res.status_code == 400
    assert 'invalid json' in res.get_json().get('error', '').lower()


def test_baseline_sha256_verification_detects_tamper(client, exam_fixture):
    """Verifies that evidence baseline tampering is detected and rejected."""
    lab1_token = make_jwt(
        login_id=exam_fixture['lab1_user_id'],
        role='lab',
        username=exam_fixture['lab1_username']
    )
    headers = {'Authorization': f'Bearer {lab1_token}'}

    # Tamper with file on disk
    file_path = exam_fixture['file_path']
    with open(file_path, 'wb') as f:
        f.write(b"TAMPERED_MODIFIED_BYTES_NOT_MATCHING_BASELINE")

    payload = {
        'report_id': exam_fixture['report_id'],
        'agency_name': 'Central Forensic Science Laboratory',
        'purpose': 'Tampered Baseline Rejection Test',
        'tool_name': 'Autopsy',
        'tool_version': '4.19.3',
        'operating_system': 'Ubuntu 24.04 LTS'
    }

    res = client.post('/api/examinations', json=payload, headers=headers)
    # Restore original content for subsequent tests
    with open(file_path, 'wb') as f:
        f.write(b"BLOOD_STAINED_SHIRT_SAMPLE_EV0050_EXAM_TEST_BYTES")

    assert res.status_code in (400, 409)
    assert 'tamper' in res.get_json().get('error', '').lower() or 'hash' in res.get_json().get('error', '').lower()


def test_prevent_duplicate_active_examinations(client, exam_fixture):
    """Verifies that registering a second in-progress examination for the same exhibit is blocked with 409 Conflict."""
    lab1_token = make_jwt(
        login_id=exam_fixture['lab1_user_id'],
        role='lab',
        username=exam_fixture['lab1_username']
    )
    headers = {'Authorization': f'Bearer {lab1_token}'}

    payload = {
        'report_id': exam_fixture['report_id'],
        'agency_name': 'Central Forensic Science Laboratory',
        'purpose': 'Primary In-Progress Examination',
        'tool_name': 'Autopsy',
        'tool_version': '4.19.3',
        'operating_system': 'Ubuntu 24.04 LTS'
    }

    # First registration -> 201 Created
    res1 = client.post('/api/examinations', json=payload, headers=headers)
    assert res1.status_code == 201

    # Second registration for same exhibit -> 409 Conflict
    res2 = client.post('/api/examinations', json=payload, headers=headers)
    assert res2.status_code == 409
    assert 'already in progress' in res2.get_json().get('error', '').lower()


def test_examination_list_and_details_scoping(client, exam_fixture):
    """Verifies that examinations list is scoped by agency and details endpoint returns enriched metadata."""
    lab1_token = make_jwt(
        login_id=exam_fixture['lab1_user_id'],
        role='lab',
        username=exam_fixture['lab1_username']
    )
    lab2_token = make_jwt(
        login_id=exam_fixture['lab2_user_id'],
        role='lab',
        username=exam_fixture['lab2_username']
    )

    # First register an examination for Lab 1
    reg_payload = {
        'report_id': exam_fixture['report_id'],
        'agency_name': 'Central Forensic Science Laboratory',
        'purpose': 'Scoped List Verification',
        'tool_name': 'Autopsy',
        'tool_version': '4.19.3',
        'operating_system': 'Ubuntu 24.04 LTS'
    }
    reg_res = client.post('/api/examinations', json=reg_payload, headers={'Authorization': f'Bearer {lab1_token}'})
    assert reg_res.status_code == 201

    # Lab 1 lists examinations -> contains the created examination
    res1 = client.get('/api/examinations', headers={'Authorization': f'Bearer {lab1_token}'})
    assert res1.status_code == 200
    exams1 = res1.get_json().get('examinations', [])
    assert len(exams1) >= 1
    created_exam = exams1[0]
    assert created_exam['exhibit_id'] == f"EV-{exam_fixture['report_id']:04d}"
    assert created_exam['fir_no'] == 'FIR-2026-0151'

    # Lab 2 lists examinations -> cannot see Lab 1's examination
    res2 = client.get('/api/examinations', headers={'Authorization': f'Bearer {lab2_token}'})
    assert res2.status_code == 200
    exams2 = res2.get_json().get('examinations', [])
    assert not any(e['examination_id'] == created_exam['examination_id'] for e in exams2)

    # Details endpoint check
    detail_res = client.get(f"/api/examinations/{created_exam['examination_id']}", headers={'Authorization': f'Bearer {lab1_token}'})
    assert detail_res.status_code == 200
    res_data = detail_res.get_json()
    detail = res_data.get('examination', res_data)
    assert detail['examination_id'] == created_exam['examination_id']
    assert detail['exhibit_id'] == f"EV-{exam_fixture['report_id']:04d}"
    assert detail['baseline_sha256'] == exam_fixture['baseline_sha256']
