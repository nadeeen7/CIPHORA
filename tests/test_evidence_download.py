import os
import hashlib
import pytest
from app.database import db_session
from app.models import (
    Login, PoliceStation, Hospital, Doctor, Lab, Crime,
    Report, AllocatedReport, ForensicReportRequest, ChainOfCustody
)
from tests.conftest import make_jwt

@pytest.fixture
def evidence_setup(app, seed_users):
    """Seed complete evidence ecosystem: police, hospital, doctor, lab, crime, report and files."""
    upload_dir = app.config['UPLOAD_FOLDER']

    with db_session() as session:
        # Create Hospital
        hosp_login = Login(user_name='city_hospital', password='Password123!', type='hospital', status='approved')
        session.add(hosp_login)
        session.flush()

        hospital = Hospital(
            name='City General Hospital',
            phone_no='555-0300',
            email_id='info@cityhosp.org',
            login_id=hosp_login.login_id
        )
        session.add(hospital)
        session.flush()

        # Create Doctor belonging to this Hospital
        doc_login = Login(user_name='dr_alice', password='Password123!', type='doctor', status='approved')
        session.add(doc_login)
        session.flush()

        doctor = Doctor(
            name='Dr. Alice Walker',
            phone_no='555-0400',
            email_id='alice@cityhosp.org',
            login_id=doc_login.login_id,
            hospital_id=hospital.hospital_id
        )
        session.add(doctor)
        session.flush()

        # Create another unauthorized Police Station & Officer
        other_police_login = Login(user_name='other_officer', password='Password123!', type='police', status='approved')
        session.add(other_police_login)
        session.flush()

        other_station = PoliceStation(
            station_name='West Precinct',
            phone_no='555-0999',
            email_id='west@police.gov',
            login_id=other_police_login.login_id
        )
        session.add(other_station)
        session.flush()

        # Link hospital to crime via ForensicReportRequest
        frr = ForensicReportRequest(
            station_id=1,
            crime_id=seed_users['crime_id'],
            hospital_id=hospital.hospital_id,
            status='approved'
        )
        session.add(frr)

        # Create physical test evidence file
        content = b"FORENSIC EVIDENCE DUMP #9081 - CRITICAL TELEMETRY TRACE DATA"
        file_sha256 = hashlib.sha256(content).hexdigest()
        file_md5 = hashlib.md5(content).hexdigest()
        filename = "evidence_9081.bin"
        filepath = os.path.join(upload_dir, filename)
        with open(filepath, 'wb') as f:
            f.write(content)

        # Create Report record in DB with explicit unanchored ID
        report = Report(
            report_id=9081,
            crime_id=seed_users['crime_id'],
            lab_id=seed_users['lab_id'],
            file_name=filename,
            status='pending',
            sha256_hash=file_sha256,
            md5_hash=file_md5,
            current_custodian_id=seed_users['lab_login_id']
        )
        session.add(report)
        session.flush()

        # Allocate report to Dr. Alice
        alloc = AllocatedReport(
            doctor_id=doctor.doctor_id,
            report_id=report.report_id,
            status='pending'
        )
        session.add(alloc)

        # Initial Chain of Custody record
        initial_coc = ChainOfCustody(
            report_id=report.report_id,
            crime_id=seed_users['crime_id'],
            actor_id=seed_users['lab_login_id'],
            source_custodian_id=None,
            destination_custodian_id=seed_users['lab_login_id'],
            action_type='COLLECTION',
            transfer_status='COMPLETED',
            integrity_status='VERIFIED',
            notes="Initial evidence uploaded by Lab"
        )
        session.add(initial_coc)
        session.commit()

        return {
            'report_id': report.report_id,
            'filename': filename,
            'filepath': filepath,
            'sha256': file_sha256,
            'content': content,
            'hospital_login_id': hosp_login.login_id,
            'doctor_login_id': doc_login.login_id,
            'doctor_id': doctor.doctor_id,
            'other_police_login_id': other_police_login.login_id,
            'police_login_id': seed_users['police_login_id'],
            'lab_login_id': seed_users['lab_login_id'],
            'admin_id': seed_users['approved_admin_id']
        }


class TestEvidenceIntegrityDownload:

    def test_authorized_police_download_verifies_sha256_and_headers(self, client, evidence_setup):
        """Police officer assigned to the case crime station can download verified evidence."""
        token = make_jwt(evidence_setup['police_login_id'], 'police', 'officer_smith')
        res = client.get(
            f"/api/evidence/download/{evidence_setup['report_id']}",
            headers={'Authorization': f"Bearer {token}"}
        )

        assert res.status_code == 200
        assert res.data == evidence_setup['content']
        assert res.headers.get('X-Evidence-SHA256') == evidence_setup['sha256']
        assert res.headers.get('X-Integrity-Status') == 'VERIFIED'
        assert 'no-store' in res.headers.get('Cache-Control', '')

        # Verify Chain of Custody CHECK_OUT event was recorded
        with db_session() as session:
            events = session.query(ChainOfCustody).filter_by(
                report_id=evidence_setup['report_id'],
                action_type='CHECK_OUT'
            ).all()
            assert len(events) >= 1
            assert events[-1].integrity_status == 'VERIFIED'
            assert events[-1].actor_id == evidence_setup['police_login_id']

    def test_admin_full_download_access(self, client, evidence_setup):
        """Admin has full cross-case authorization to download evidence."""
        token = make_jwt(evidence_setup['admin_id'], 'admin', 'superadmin')
        res = client.get(
            f"/api/evidence/download/{evidence_setup['report_id']}",
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 200
        assert res.headers.get('X-Integrity-Status') == 'VERIFIED'

    def test_doctor_assigned_report_download(self, client, evidence_setup):
        """Doctor allocated to report can download evidence."""
        token = make_jwt(evidence_setup['doctor_login_id'], 'doctor', 'dr_alice')
        res = client.get(
            f"/api/evidence/download/{evidence_setup['report_id']}",
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 200
        assert res.data == evidence_setup['content']

    def test_unauthorized_cross_case_download_is_denied(self, client, evidence_setup):
        """Police officer from another station is forbidden (403) from downloading unrelated evidence."""
        token = make_jwt(evidence_setup['other_police_login_id'], 'police', 'other_officer')
        res = client.get(
            f"/api/evidence/download/{evidence_setup['report_id']}",
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 403
        data = res.get_json()
        assert 'Access denied' in data['error']

    def test_tampered_file_delivery_denied_and_alert_recorded(self, client, evidence_setup):
        """
        CRITICAL FORENSIC REQUIREMENT:
        When physical file content is altered on disk, normal delivery must be denied (409 Conflict),
        the stored baseline hash must NOT be overwritten, and a tamper event must be recorded.
        """
        # Tamper the file on disk
        tampered_content = b"MALICIOUS INJECTION - CORRUPTED EVIDENCE TRACE DATA"
        with open(evidence_setup['filepath'], 'wb') as f:
            f.write(tampered_content)

        token = make_jwt(evidence_setup['admin_id'], 'admin', 'superadmin')
        res = client.get(
            f"/api/evidence/download/{evidence_setup['report_id']}",
            headers={'Authorization': f"Bearer {token}"}
        )

        assert res.status_code == 409
        data = res.get_json()
        assert 'integrity violation' in data['error'].lower()
        assert data['status'] == 'tampered'
        assert data['expected_hash'] == evidence_setup['sha256']
        assert data['calculated_hash'] == hashlib.sha256(tampered_content).hexdigest()

        # Verify DB state: stored hash is PRESERVED, report marked tampered, CoC alert recorded
        with db_session() as session:
            rep = session.query(Report).filter_by(report_id=evidence_setup['report_id']).first()
            assert rep.sha256_hash == evidence_setup['sha256']  # NEVER OVERWRITTEN!
            assert rep.status == 'tampered'

            tamper_coc = session.query(ChainOfCustody).filter_by(
                report_id=evidence_setup['report_id'],
                action_type='TAMPER_DETECTED'
            ).first()
            assert tamper_coc is not None
            assert tamper_coc.integrity_status == 'COMPROMISED'

    def test_missing_file_on_disk_denied_with_404(self, client, evidence_setup):
        """Missing file returns 404 and flags record as missing."""
        if os.path.exists(evidence_setup['filepath']):
            os.remove(evidence_setup['filepath'])

        token = make_jwt(evidence_setup['admin_id'], 'admin', 'superadmin')
        res = client.get(
            f"/api/evidence/download/{evidence_setup['report_id']}",
            headers={'Authorization': f"Bearer {token}"}
        )

        assert res.status_code == 404
        data = res.get_json()
        assert data['status'] == 'missing'

    def test_path_traversal_attack_denied(self, client, app, evidence_setup):
        """Path traversal patterns in report file_name are rejected (400)."""
        with db_session() as session:
            rep = session.query(Report).filter_by(report_id=evidence_setup['report_id']).first()
            rep.file_name = "../../../etc/shadow"
            session.commit()

        token = make_jwt(evidence_setup['admin_id'], 'admin', 'superadmin')
        res = client.get(
            f"/api/evidence/download/{evidence_setup['report_id']}",
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 400
        assert 'Invalid evidence file path' in res.get_json()['error']

    def test_missing_baseline_hash_returns_422(self, client, app, evidence_setup):
        """Report with no baseline hash cannot be verified and returns 422."""
        with db_session() as session:
            # Recreate file
            with open(evidence_setup['filepath'], 'wb') as f:
                f.write(evidence_setup['content'])
            rep = session.query(Report).filter_by(report_id=evidence_setup['report_id']).first()
            rep.sha256_hash = None
            rep.file_name = evidence_setup['filename']
            session.commit()

        token = make_jwt(evidence_setup['admin_id'], 'admin', 'superadmin')
        res = client.get(
            f"/api/evidence/download/{evidence_setup['report_id']}",
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 422
        assert 'baseline SHA-256' in res.get_json()['error']

    def test_on_demand_verification_endpoint(self, client, evidence_setup):
        """GET /api/evidence/<id>/verify validates integrity without downloading."""
        with db_session() as session:
            with open(evidence_setup['filepath'], 'wb') as f:
                f.write(evidence_setup['content'])
            rep = session.query(Report).filter_by(report_id=evidence_setup['report_id']).first()
            rep.sha256_hash = evidence_setup['sha256']
            rep.file_name = evidence_setup['filename']
            session.commit()

        token = make_jwt(evidence_setup['police_login_id'], 'police', 'officer_smith')
        res = client.get(
            f"/api/evidence/{evidence_setup['report_id']}/verify",
            headers={'Authorization': f"Bearer {token}"}
        )
        assert res.status_code == 200
        data = res.get_json()
        assert data['verified'] is True
        assert data['match'] is True
        assert data['sha256_hash'] == evidence_setup['sha256']

