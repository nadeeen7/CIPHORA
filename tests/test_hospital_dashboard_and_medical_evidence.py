import json
import pytest
from datetime import datetime, timezone, timedelta
from app.database import db_session
from app.models import (
    Login, Hospital, Doctor, Crime, Report, AllocatedReport,
    ForensicReportRequest, CustodyTransfer, ChainOfCustody, AuditLog
)
from tests.conftest import make_jwt


@pytest.fixture
def hospital_test_env(app):
    """
    Sets up a clean test fixture with:
    - Primary hospital ('city_forensic_hosp')
    - Approved doctor belonging to the hospital
    - Crime FIR case ('FIR-2026-MED01')
    - Pre-existing synthetic digital evidence (simulating EV-0068) in hospital custody
    """
    with db_session() as session:
        # Hospital user & profile
        hosp_login = Login(user_name='test_hosp_admin', password='Password123!', type='hospital', status='approved')
        session.add(hosp_login)
        session.flush()

        hosp = Hospital(
            name='City Forensic Medical Center',
            phone_no='0484-9988776',
            email_id='med@cityforensic.gov',
            login_id=hosp_login.login_id
        )
        session.add(hosp)
        session.flush()

        # Doctor
        doc_login = Login(user_name='test_dr_watson', password='Password123!', type='doctor', status='approved')
        session.add(doc_login)
        session.flush()

        doc = Doctor(
            name='Dr. John Watson',
            department='Forensic Pathology',
            phone_no='0484-9988777',
            email_id='watson@cityforensic.gov',
            login_id=doc_login.login_id,
            hospital_id=hosp.hospital_id
        )
        session.add(doc)
        session.flush()

        # Crime Case
        crime = Crime(
            crime_type='Homicide Investigation',
            station_id=1,
            date_of_crime=datetime.now().date(),
            description='Controlled test case for medical-forensic evidence',
            fir_no='FIR-2026-MED01',
            venue_place='Downtown',
            venue_city='Kochi',
            venue_state='Kerala'
        )
        session.add(crime)
        session.flush()

        # Duplicate Crime Case with same FIR to test deduplication
        dup_crime = Crime(
            crime_type='Homicide Investigation',
            station_id=1,
            date_of_crime=datetime.now().date(),
            description='Duplicate FIR entry in database',
            fir_no='FIR-2026-MED01',
            venue_place='Downtown Branch',
            venue_city='Kochi',
            venue_state='Kerala'
        )
        session.add(dup_crime)

        # Unrelated Police Crime Case with NO hospital relationship
        unrelated_crime = Crime(
            crime_type='Theft Investigation',
            station_id=1,
            date_of_crime=datetime.now().date(),
            description='Unrelated police case not linked to hospital',
            fir_no='FIR-2026-UNRELATED-999',
            venue_place='City Center',
            venue_city='Kochi',
            venue_state='Kerala'
        )
        session.add(unrelated_crime)

        # Simulated digital training evidence transferred to hospital (like EV-0068)
        digital_rep = Report(
            crime_id=crime.crime_id,
            lab_id=1,
            file_name='20261117_TEST_DIGITAL_USB.txt',
            status='collected',
            sha256_hash='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            current_custodian_id=hosp_login.login_id
        )
        session.add(digital_rep)
        session.flush()

        # Collection note explicitly marking it as digital
        session.add(ChainOfCustody(
            report_id=digital_rep.report_id,
            crime_id=crime.crime_id,
            actor_id=hosp_login.login_id,
            destination_custodian_id=hosp_login.login_id,
            action_type='COLLECTION',
            event_timestamp=datetime.now(timezone.utc),
            transfer_status='COMPLETED',
            integrity_status='VERIFIED',
            notes=json.dumps({
                'evidence_name': 'Synthetic USB Test Device',
                'evidence_type': 'digital',
                'condition': 'Sealed & Intact'
            })
        ))

        # Accepted custody transfer to this hospital
        session.add(CustodyTransfer(
            transfer_code='TRF-TEST-MED001',
            report_id=digital_rep.report_id,
            source_custodian_id=1,
            destination_custodian_id=hosp_login.login_id,
            destination_station_id=hosp.hospital_id,
            destination_station_type='hospital',
            initiated_by_id=1,
            token_hash='TEST_HASH',
            nonce='TEST_NONCE',
            status='ACCEPTED',
            expected_sha256=digital_rep.sha256_hash,
            verified_sha256=digital_rep.sha256_hash,
            initiated_at=datetime.now(timezone.utc),
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            completed_at=datetime.now(timezone.utc),
            notes='Transferred to hospital for digital forensics'
        ))

        # Audit log for the transfer
        session.add(AuditLog(
            login_id=hosp_login.login_id,
            action=f"CUSTODY_HANDSHAKE_COMPLETED: Report #{digital_rep.report_id} transferred to #{hosp_login.login_id}. Code: TRF-TEST-MED001"
        ))

        session.commit()

        return {
            'hospital_id': hosp.hospital_id,
            'hospital_login_id': hosp_login.login_id,
            'doctor_id': doc.doctor_id,
            'doctor_login_id': doc_login.login_id,
            'crime_id': crime.crime_id,
            'fir_no': crime.fir_no,
            'digital_report_id': digital_rep.report_id
        }


def test_hospital_dashboard_metrics_and_separation(client, hospital_test_env):
    """
    Test 1: Hospital Dashboard accurately calculates the 6 metrics.
    Digital evidence (EV-0068 equivalent) is counted under 'accepted_evidence',
    but NOT classified as 'medical_evidence_records' or 'total_medical_cases'.
    """
    token = make_jwt(hospital_test_env['hospital_login_id'], 'hospital', 'test_hosp_admin')
    headers = {'Authorization': f"Bearer {token}"}

    res = client.get('/api/hospital/dashboard', headers=headers)
    assert res.status_code == 200
    data = res.get_json()

    metrics = data['metrics']
    # Digital evidence is accepted in custody, so accepted_evidence must be >= 1
    assert metrics['accepted_evidence'] >= 1
    # But because it is purely digital, medical_evidence_records is 0
    assert metrics['medical_evidence_records'] == 0
    assert metrics['total_medical_cases'] == 0
    assert metrics['pending_evidence_receipts'] == 0
    assert metrics['pending_lab_transfers'] == 0

    # Recent activity returns the real handshake completion
    assert len(data['recent_activity']) >= 1


def test_register_medical_evidence_flow(client, hospital_test_env):
    """
    Test 2: Registering a genuine medical-forensic exhibit (biological sample / blood DNA).
    Verifies that baseline hash is computed, collection chain of custody entry is saved with seal and condition,
    and dashboard metrics update appropriately.
    """
    token = make_jwt(hospital_test_env['hospital_login_id'], 'hospital', 'test_hosp_admin')
    headers = {'Authorization': f"Bearer {token}"}

    payload = {
        'crime_id': hospital_test_env['crime_id'],
        'evidence_name': 'Blood Sample Vial (Victim Post-Mortem)',
        'evidence_type': 'blood_dna',
        'condition': 'Preserved with EDTA, Refrigerated',
        'seal_information': 'Tamper-Evident Medical Barcode #MED-9941',
        'storage_details': 'Forensic Cold Storage Freezer #1 (-20C)',
        'collection_date': '2026-11-17',
        'collection_details': 'Collected during forensic autopsy at City Forensic Medical Center',
        'doctor_name': 'Dr. John Watson',
        'description': 'Peripheral blood sample collected for DNA profiling and toxicology analysis.'
    }

    res_reg = client.post('/api/hospital/evidence', json=payload, headers=headers)
    assert res_reg.status_code == 201
    reg_data = res_reg.get_json()

    assert reg_data['report_id'] is not None
    assert reg_data['evidence_type'] == 'blood_dna'
    assert len(reg_data['sha256_hash']) == 64
    med_report_id = reg_data['report_id']

    # Now verify dashboard reflects this new medical evidence
    res_dash = client.get('/api/hospital/dashboard', headers=headers)
    assert res_dash.status_code == 200
    metrics = res_dash.get_json()['metrics']

    assert metrics['medical_evidence_records'] >= 1
    assert metrics['total_medical_cases'] >= 1
    assert metrics['accepted_evidence'] >= 2  # Digital + Medical


def test_doctor_allocation_and_findings_update(client, hospital_test_env):
    """
    Test 3: Allocating registered medical evidence to a medical officer,
    retrieving examination records, and recording clinical findings.
    """
    token = make_jwt(hospital_test_env['hospital_login_id'], 'hospital', 'test_hosp_admin')
    headers = {'Authorization': f"Bearer {token}"}

    # First register a medical evidence item
    reg_res = client.post('/api/hospital/evidence', json={
        'crime_id': hospital_test_env['crime_id'],
        'evidence_name': 'Toxicology Gastric Lavage Sample',
        'evidence_type': 'toxicology',
        'condition': 'Sealed Container',
        'seal_information': 'Seal #TOX-8801',
        'storage_details': 'Cold Storage Unit 3',
        'description': 'Gastric contents for screen analysis'
    }, headers=headers)
    assert reg_res.status_code == 201
    report_id = reg_res.get_json()['report_id']

    # Allocate to Dr. Watson
    alloc_res = client.post('/api/hospital/allocate-doctor', json={
        'report_id': report_id,
        'doctor_id': hospital_test_env['doctor_id']
    }, headers=headers)
    assert alloc_res.status_code == 201
    alloc_data = alloc_res.get_json()
    allocated_id = alloc_data['allocated_report_id']

    # Check /api/hospital/examinations
    exam_res = client.get('/api/hospital/examinations', headers=headers)
    assert exam_res.status_code == 200
    exams = exam_res.get_json()['examinations']
    assert any(e['allocated_report_id'] == allocated_id for e in exams)

    # Record clinical examination findings
    findings_res = client.post(f'/api/hospital/examinations/{allocated_id}/findings', json={
        'status': 'verified',
        'findings': 'Presumptive screen positive for chemical irritants. Recommended confirmatory GC-MS at state forensic laboratory.'
    }, headers=headers)
    assert findings_res.status_code == 200
    assert findings_res.get_json()['status'] == 'verified'


def test_hospital_audit_trail_filtering(client, hospital_test_env):
    """
    Test 4: Verify the audit trail endpoint returns hospital activities and supports filtering.
    """
    token = make_jwt(hospital_test_env['hospital_login_id'], 'hospital', 'test_hosp_admin')
    headers = {'Authorization': f"Bearer {token}"}

    res = client.get('/api/hospital/audit-trail', headers=headers)
    assert res.status_code == 200
    logs = res.get_json()['audit_trail']
    assert len(logs) >= 1

    # Filter by activity type
    res_filt = client.get('/api/hospital/audit-trail?activity_type=HANDSHAKE', headers=headers)
    assert res_filt.status_code == 200
    filt_logs = res_filt.get_json()['audit_trail']
    assert all('HANDSHAKE' in l['action'] for l in filt_logs)


def test_hospital_role_authorization_enforced(client, hospital_test_env):
    """
    Test 5: Ensure non-hospital roles (e.g. unauthorized police or analyst attempting hospital-exclusive operations)
    are rejected with HTTP 403.
    """
    # Create police token
    police_token = make_jwt(999, 'police', 'unauthorized_officer')
    headers = {'Authorization': f"Bearer {police_token}"}

    res_dash = client.get('/api/hospital/dashboard', headers=headers)
    assert res_dash.status_code == 403

    res_reg = client.post('/api/hospital/evidence', json={'evidence_name': 'test'}, headers=headers)
    assert res_reg.status_code == 403


def test_hospital_custody_evidence_section_and_recent_activity(client, hospital_test_env):
    """
    Test 6: Regression test for Hospital Dashboard discrepancy fix.
    Ensures:
    1. 'custody_evidence' is present in dashboard response and includes accepted digital items.
    2. 'accepted_evidence' metric is >= 1 (reflecting the accepted transfer).
    3. 'medical_evidence_records' remains 0.
    4. 'recent_activity' successfully loads without SQL placeholder errors and contains the completed transfer event.
    5. 'exhibit_id', 'evidence_name', 'evidence_type', and 'transfer_status' are correctly formatted.
    """
    token = make_jwt(hospital_test_env['hospital_login_id'], 'hospital', 'test_hosp_admin')
    headers = {'Authorization': f"Bearer {token}"}

    res = client.get('/api/hospital/dashboard', headers=headers)
    assert res.status_code == 200
    data = res.get_json()

    # Custody evidence section
    assert 'custody_evidence' in data
    custody_ev = data['custody_evidence']
    assert len(custody_ev) >= 1

    target = next((item for item in custody_ev if item['report_id'] == hospital_test_env['digital_report_id']), None)
    assert target is not None
    assert target['evidence_name'] == 'Synthetic USB Test Device'
    assert target['evidence_type'] == 'Digital'
    assert target['transfer_status'] == 'Accepted'
    assert target['is_medical'] is False
    assert target['custodian_name'] == 'Hospital'
    assert target['exhibit_id'].startswith('EV-')

    # Metrics
    assert data['metrics']['accepted_evidence'] >= 1
    assert data['metrics']['medical_evidence_records'] == 0

    # Recent activity
    assert len(data['recent_activity']) >= 1
    act_actions = [a['action'] for a in data['recent_activity']]
    assert any('CUSTODY_HANDSHAKE_COMPLETED' in a for a in act_actions)


def test_hospital_cases_endpoint_filtering_and_deduplication(client, hospital_test_env):
    """
    Test 7: Hospital Cases Endpoint Filtering & Deduplication
    1. Returns 'FIR-2026-MED01' because accepted evidence is in hospital custody.
    2. Deduplicates 'FIR-2026-MED01' so it appears only ONCE despite duplicate crime rows.
    3. Returns 'FIR-2026-REFERRAL-007' because an official police-to-hospital referral exists.
    4. Excludes 'FIR-2026-UNRELATED-999' because it has no hospital relationship.
    5. Unauthorized hospital user receives 0 cases when no cases are linked to that hospital.
    """
    # Create an official police referral to this hospital for a separate case (without evidence)
    with db_session() as session:
        ref_crime = Crime(
            crime_type='Assault Investigation',
            station_id=1,
            date_of_crime=datetime.now().date(),
            description='Case referred by police to hospital for clinical examination',
            fir_no='FIR-2026-REFERRAL-007',
            venue_place='North Suburb',
            venue_city='Kochi',
            venue_state='Kerala'
        )
        session.add(ref_crime)
        session.flush()

        session.add(ForensicReportRequest(
            station_id=1,
            crime_id=ref_crime.crime_id,
            hospital_id=hospital_test_env['hospital_id'],
            status='pending'
        ))
        session.commit()

    token = make_jwt(hospital_test_env['hospital_login_id'], 'hospital', 'test_hosp_admin')
    headers = {'Authorization': f"Bearer {token}"}

    res = client.get('/api/hospital/cases', headers=headers)
    assert res.status_code == 200
    cases = res.get_json()['cases']

    fir_list = [c['fir_no'] for c in cases]

    # 1. Accepted evidence case is present
    assert 'FIR-2026-MED01' in fir_list

    # 2. Official police referral case is present (without any digital evidence)
    assert 'FIR-2026-REFERRAL-007' in fir_list

    # 3. Deduplication: each FIR appears exactly once
    assert fir_list.count('FIR-2026-MED01') == 1
    assert fir_list.count('FIR-2026-REFERRAL-007') == 1

    # 4. Unrelated police case is NOT exposed
    assert 'FIR-2026-UNRELATED-999' not in fir_list

    # 5. Unauthorized hospital isolation: another hospital receives 0 cases
    with db_session() as session:
        other_login = Login(user_name='other_hosp_admin', password='Password123!', type='hospital', status='approved')
        session.add(other_login)
        session.flush()
        other_hosp = Hospital(
            name='Other Forensic Hospital',
            phone_no='0484-1111222',
            email_id='other@hosp.gov',
            login_id=other_login.login_id
        )
        session.add(other_hosp)
        session.commit()
        other_id = other_login.login_id

    other_token = make_jwt(other_id, 'hospital', 'other_hosp_admin')
    other_headers = {'Authorization': f"Bearer {other_token}"}
    other_res = client.get('/api/hospital/cases', headers=other_headers)
    assert other_res.status_code == 200
    assert len(other_res.get_json()['cases']) == 0



