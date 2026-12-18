import os
import hashlib
import pytest
from app.database import db_session
from app.models import (
    Login, Hospital, Doctor, Crime, Report, AllocatedReport,
    ForensicReportRequest, ReportVerified, ChainOfCustody
)
from tests.conftest import make_jwt

@pytest.fixture
def workflow_setup(app, seed_users):
    """Seed hospital, multiple doctors (one approved, one unapproved, one from other hospital), crime and report."""
    upload_dir = app.config['UPLOAD_FOLDER']

    with db_session() as session:
        # 1. Primary Hospital
        hosp_login = Login(user_name='st_jude_hosp', password='Password123!', type='hospital', status='approved')
        session.add(hosp_login)
        session.flush()

        hospital = Hospital(
            name='St. Jude Hospital',
            phone_no='555-0800',
            email_id='admin@stjude.org',
            login_id=hosp_login.login_id
        )
        session.add(hospital)
        session.flush()

        # 2. Approved Doctor belonging to Primary Hospital
        doc1_login = Login(user_name='dr_bruce', password='Password123!', type='doctor', status='approved')
        session.add(doc1_login)
        session.flush()

        doctor1 = Doctor(
            name='Dr. Bruce Wayne',
            phone_no='555-0801',
            email_id='bruce@stjude.org',
            login_id=doc1_login.login_id,
            hospital_id=hospital.hospital_id
        )
        session.add(doctor1)

        # 3. Unapproved Doctor belonging to Primary Hospital
        doc2_login = Login(user_name='dr_clark', password='Password123!', type='doctor', status='pending')
        session.add(doc2_login)
        session.flush()

        doctor2 = Doctor(
            name='Dr. Clark Kent',
            phone_no='555-0802',
            email_id='clark@stjude.org',
            login_id=doc2_login.login_id,
            hospital_id=hospital.hospital_id
        )
        session.add(doctor2)

        # 4. Another Hospital & Doctor
        other_hosp_login = Login(user_name='other_hosp', password='Password123!', type='hospital', status='approved')
        session.add(other_hosp_login)
        session.flush()

        other_hospital = Hospital(
            name='Other General Hospital',
            phone_no='555-0899',
            email_id='other@hosp.org',
            login_id=other_hosp_login.login_id
        )
        session.add(other_hospital)
        session.flush()

        doc3_login = Login(user_name='dr_diana', password='Password123!', type='doctor', status='approved')
        session.add(doc3_login)
        session.flush()

        doctor3 = Doctor(
            name='Dr. Diana Prince',
            phone_no='555-0803',
            email_id='diana@otherhosp.org',
            login_id=doc3_login.login_id,
            hospital_id=other_hospital.hospital_id
        )
        session.add(doctor3)
        session.flush()

        # 5. Connect Primary Hospital to Crime
        frr = ForensicReportRequest(
            station_id=1,
            crime_id=seed_users['crime_id'],
            hospital_id=hospital.hospital_id,
            status='approved'
        )
        session.add(frr)

        # 6. Physical report file and DB record
        content = b"AUTOPSY & TOXICOLOGY REPORT #4421"
        file_sha256 = hashlib.sha256(content).hexdigest()
        filename = "autopsy_4421.pdf"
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
            current_custodian_id=hosp_login.login_id
        )
        session.add(report)
        session.commit()

        return {
            'hospital_login_id': hosp_login.login_id,
            'hospital_id': hospital.hospital_id,
            'dr_bruce_login_id': doc1_login.login_id,
            'dr_bruce_id': doctor1.doctor_id,
            'dr_clark_id': doctor2.doctor_id,
            'dr_diana_id': doctor3.doctor_id,
            'other_hosp_login_id': other_hosp_login.login_id,
            'report_id': report.report_id
        }


class TestDoctorWorkflow:

    def test_hospital_lists_approved_doctors(self, client, workflow_setup):
        """Hospital can list only its approved doctors."""
        token = make_jwt(workflow_setup['hospital_login_id'], 'hospital', 'st_jude_hosp')
        res = client.get('/api/hospital/doctors', headers={'Authorization': f"Bearer {token}"})

        assert res.status_code == 200
        data = res.get_json()
        assert 'doctors' in data
        doc_ids = [d['doctor_id'] for d in data['doctors']]
        assert workflow_setup['dr_bruce_id'] in doc_ids
        assert workflow_setup['dr_clark_id'] not in doc_ids  # Clark is pending!
        assert workflow_setup['dr_diana_id'] not in doc_ids  # Diana is in other hospital!

    def test_hospital_allocates_report_to_doctor_and_records_custody(self, client, workflow_setup):
        """Hospital allocates report to an approved doctor, recording custody and notification."""
        token = make_jwt(workflow_setup['hospital_login_id'], 'hospital', 'st_jude_hosp')
        payload = {
            'report_id': workflow_setup['report_id'],
            'doctor_id': workflow_setup['dr_bruce_id']
        }
        res = client.post('/api/hospital/allocate-doctor', json=payload, headers={'Authorization': f"Bearer {token}"})

        assert res.status_code == 201
        data = res.get_json()
        assert data['report_id'] == workflow_setup['report_id']
        assert data['doctor_id'] == workflow_setup['dr_bruce_id']

        # Verify DB: allocated_report and ChainOfCustody
        with db_session() as session:
            alloc = session.query(AllocatedReport).filter_by(
                report_id=workflow_setup['report_id'],
                doctor_id=workflow_setup['dr_bruce_id']
            ).first()
            assert alloc is not None
            assert alloc.status == 'pending'

            coc = session.query(ChainOfCustody).filter_by(
                report_id=workflow_setup['report_id'],
                action_type='ALLOCATION'
            ).first()
            assert coc is not None
            assert coc.destination_custodian_id == workflow_setup['dr_bruce_login_id']

    def test_hospital_cannot_allocate_to_unaffiliated_doctor(self, client, workflow_setup):
        """Hospital cannot allocate a report to a doctor belonging to a different hospital."""
        token = make_jwt(workflow_setup['hospital_login_id'], 'hospital', 'st_jude_hosp')
        payload = {
            'report_id': workflow_setup['report_id'],
            'doctor_id': workflow_setup['dr_diana_id']
        }
        res = client.post('/api/hospital/allocate-doctor', json=payload, headers={'Authorization': f"Bearer {token}"})

        assert res.status_code == 404
        assert 'does not belong to this hospital' in res.get_json()['error']

    def test_duplicate_allocation_is_rejected(self, client, workflow_setup):
        """Prevent allocating the same report twice to the same doctor (409 Conflict)."""
        token = make_jwt(workflow_setup['hospital_login_id'], 'hospital', 'st_jude_hosp')
        payload = {
            'report_id': workflow_setup['report_id'],
            'doctor_id': workflow_setup['dr_bruce_id']
        }
        # First allocation
        res1 = client.post('/api/hospital/allocate-doctor', json=payload, headers={'Authorization': f"Bearer {token}"})
        assert res1.status_code == 201

        # Duplicate allocation attempt
        res2 = client.post('/api/hospital/allocate-doctor', json=payload, headers={'Authorization': f"Bearer {token}"})
        assert res2.status_code == 409
        assert 'already been allocated' in res2.get_json()['error']

    def test_doctor_views_and_verifies_allocated_report(self, client, workflow_setup):
        """Doctor views allocated report and submits review/verification."""
        # 1. Allocate
        hosp_token = make_jwt(workflow_setup['hospital_login_id'], 'hospital', 'st_jude_hosp')
        alloc_res = client.post('/api/hospital/allocate-doctor', json={
            'report_id': workflow_setup['report_id'],
            'doctor_id': workflow_setup['dr_bruce_id']
        }, headers={'Authorization': f"Bearer {hosp_token}"})
        alloc_id = alloc_res.get_json()['allocated_report_id']

        # 2. Doctor fetches reports
        doc_token = make_jwt(workflow_setup['dr_bruce_login_id'], 'doctor', 'dr_bruce')
        list_res = client.get('/api/doctor/reports', headers={'Authorization': f"Bearer {doc_token}"})
        assert list_res.status_code == 200
        reports = list_res.get_json()['reports']
        assert any(r['report_id'] == workflow_setup['report_id'] for r in reports)

        # 3. Doctor submits verification
        verify_res = client.post(
            f'/api/doctor/verify-report/{alloc_id}',
            json={'status': 'verified'},
            headers={'Authorization': f"Bearer {doc_token}"}
        )
        assert verify_res.status_code == 200
        assert 'marked as verified' in verify_res.get_json()['message']

        # 4. Check DB for ChainOfCustody and ReportVerified records
        with db_session() as session:
            verified_entry = session.query(ReportVerified).filter_by(
                allocate_report_id=alloc_id
            ).first()
            assert verified_entry is not None
            assert verified_entry.status == 'verified'

            coc = session.query(ChainOfCustody).filter_by(
                report_id=workflow_setup['report_id'],
                action_type='VERIFIED'
            ).first()
            assert coc is not None
            assert coc.actor_id == workflow_setup['dr_bruce_login_id']
